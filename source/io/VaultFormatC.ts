import { Layerr } from "layerr";
import { VaultFormatB } from "./VaultFormatB.js";
import { Vault } from "../core/Vault.js";
import { getSharedAppEnv } from "../env/appEnv.js";
import { getMasterPassword } from "../credentials/memory/password.js";
import { Credentials } from "../credentials/Credentials.js";
import { historyArrayToString, historyStringToArray } from "./common.js";
import { mergeRawVaults } from "./formatB/merge.js";
import {
    hasValidSignature,
    sign,
    stripSignature,
    vaultContentsEncrypted
} from "./formatC/signing.js";
import {
    FormatCKdfConfirmReason,
    FormatCKdfParams,
    consumeFormatCCreation,
    formatCError,
    getFormatCHooks,
    getFormatCPasswordKey,
    getFormatCSession,
    getV3,
    nextVaultRecord,
    setFormatCPasswordKey,
    setFormatCSession
} from "./formatC/sessions.js";
import { base64ToBytes, bytesToBase64 } from "../tools/encoding.js";
import { FormatBVault, History, VaultFormatID } from "../types.js";

/** iocane/3 content type for vault files */
export const FORMAT_C_CONTENT_TYPE = "buttercup-vault";

function exceeds(kdf: FormatCKdfParams, limit: FormatCKdfParams): boolean {
    return kdf.m > limit.m || kdf.t > limit.t || kdf.p > limit.p;
}

function vaultIDFromHistory(history: History): string {
    try {
        return JSON.parse(history[0]).id || "";
    } catch (err) {
        return "";
    }
}

/**
 * Format C: the format-B data model (same JSON, gzip-compressed) sealed in an
 * iocane/3 container: Argon2id, a random data key wrapped in key slots,
 * XChaCha20-Poly1305 with key commitment, an authenticated save counter.
 * File contents: "b~>buttercup/c" + base64(IOC3 container).
 */
export class VaultFormatC extends VaultFormatB {
    static async encodeRaw(rawContent: History, credentials: Credentials): Promise<string> {
        const compress = getSharedAppEnv().getProperty("compression/v2/compressText");
        const v3 = getV3();
        const masterPassword = getMasterPassword(credentials.id);
        if (!masterPassword) {
            throw new Layerr("Failed encoding format-C vault: No master password");
        }
        // compressText returns base64(gzip): store the raw gzip bytes
        const plaintext = base64ToBytes(await compress(historyArrayToString(rawContent)));
        const vaultID = vaultIDFromHistory(rawContent);
        const entry = getFormatCSession(credentials.id);
        let data: Uint8Array;
        if (entry && entry.session.isValid && entry.vaultID !== vaultID) {
            throw formatCError(
                "FORMAT_C_NO_SESSION",
                "Failed encoding format-C vault: the open session belongs to another vault"
            );
        }
        if (entry && entry.session.isValid) {
            if (entry.password !== masterPassword) {
                // Master password changed: rotate the data key, keep recipients
                const hasKeyfile = v3
                    .describeSlots(entry.session)
                    .some((slot: { type: string }) => slot.type === "password+keyfile");
                if (hasKeyfile) {
                    throw new Layerr(
                        "Failed changing password: keyfile vaults are not supported here yet"
                    );
                }
                const previousEpoch = entry.session.epochId;
                // One Argon2id run for the vault and the stored source record
                const key = await v3.newPasswordKey(masterPassword, entry.session.kdf);
                entry.session = await v3.rekey(entry.session, {
                    password: { key },
                    writeLinks: !!getFormatCHooks().writeEpochLinks
                });
                entry.password = masterPassword;
                setFormatCPasswordKey(credentials.id, key);
                // Retired in the vault record once the write succeeds
                entry.pendingEpoch = {
                    current: entry.session.epochId,
                    retire: [...(entry.pendingEpoch?.retire || []), previousEpoch]
                };
            }
            data = v3.sealWithSession(entry.session, plaintext);
        } else {
            // A new file (new id, counter 0) only when creating or converting:
            // otherwise rollback and key-epoch history would reset silently
            if (!consumeFormatCCreation(credentials.id)) {
                throw formatCError(
                    "FORMAT_C_NO_SESSION",
                    "Failed encoding format-C vault: no open format-C session (unlock the vault again)"
                );
            }
            const hooks = getFormatCHooks();
            const key = await v3.newPasswordKey(
                masterPassword,
                hooks.kdfProfile || v3.ARGON2_PROFILES.standard
            );
            const created = await v3.createContainer(plaintext, {
                password: { key },
                contentType: FORMAT_C_CONTENT_TYPE
            });
            setFormatCPasswordKey(credentials.id, key);
            setFormatCSession(credentials.id, {
                session: created.session,
                password: masterPassword,
                vaultID
            });
            data = created.data;
        }
        return sign(bytesToBase64(data));
    }

    static getFormatID(): VaultFormatID {
        return VaultFormatID.C;
    }

    static isEncrypted(contents: string): boolean {
        return vaultContentsEncrypted(contents);
    }

    static async parseEncrypted(
        encryptedContent: string,
        credentials: Credentials
    ): Promise<History> {
        if (!hasValidSignature(encryptedContent)) {
            throw new Error("No valid signature in vault");
        }
        const v3 = getV3();
        const hooks = getFormatCHooks();
        const decompress = getSharedAppEnv().getProperty("compression/v2/decompressText");
        const data = base64ToBytes(stripSignature(encryptedContent));
        const masterPassword = getMasterPassword(credentials.id);
        // Unauthenticated peek - used only to pick the rollback record and to
        // decide whether to ask the user before running an expensive KDF
        const info = v3.inspectContainer(data);
        const record = hooks.getVaultRecord ? await hooks.getVaultRecord(info.fileId) : null;
        let opened: {
            plaintext: Uint8Array;
            session: any;
            seq: number;
            fileId: string;
            epochId: string;
            linkKeyId: string;
            linkedKeyIds: string[];
        } = null;
        let pendingKey: any = null;
        // Fast path: a newer save of the file we already have open (no KDF)
        const entry = getFormatCSession(credentials.id);
        if (entry && entry.session.isValid && entry.password === masterPassword) {
            try {
                opened = v3.openWithSession(entry.session, data, {
                    expectedContentType: FORMAT_C_CONTENT_TYPE
                });
            } catch (err) {
                if (err?.code !== "WRONG_CREDENTIALS") throw err;
                // rekeyed elsewhere (or another file): full open below
            }
        }
        // A password key from unlocking the stored source record (or an
        // earlier open) fits if the file still uses its salt: no KDF at all
        const heldKey = getFormatCPasswordKey(credentials.id);
        if (!opened && heldKey && v3.passwordKeyMatches(heldKey, data)) {
            opened = await v3.openContainer(
                data,
                { type: "password-key", key: heldKey },
                { expectedContentType: FORMAT_C_CONTENT_TYPE }
            );
        }
        if (!opened) {
            const deviceLimit: FormatCKdfParams = hooks.maxKdf || v3.DEVICE_KDF_LIMITS.desktop;
            let reason: FormatCKdfConfirmReason = null;
            if (exceeds(info.kdf, deviceLimit)) {
                reason = "device-limit";
            } else if (record && exceeds(info.kdf, record.kdf)) {
                reason = "increased";
            }
            if (reason) {
                const confirmed = hooks.confirmKdf
                    ? await hooks.confirmKdf({
                          kdf: info.kdf,
                          reason,
                          previous: record?.kdf || null
                      })
                    : reason === "increased";
                if (!confirmed) {
                    throw new Layerr(
                        { info: { code: "KDF_LIMIT_EXCEEDED", kdf: info.kdf, reason } },
                        `Vault key derivation settings (Argon2id m=${info.kdf.m} KiB, t=${info.kdf.t}, p=${info.kdf.p}) were not accepted`
                    );
                }
            }
            // policy decided above: allow exactly the inspected parameters
            const key = await v3.derivePasswordKey(data, masterPassword, { maxKdf: info.kdf });
            try {
                opened = await v3.openContainer(
                    data,
                    { type: "password-key", key },
                    { expectedContentType: FORMAT_C_CONTENT_TYPE }
                );
            } catch (err) {
                key.destroy();
                throw err;
            }
            // Kept for sealing the source record: committed below once accepted
            pendingKey = key;
        }
        const { plaintext, session, seq, fileId, epochId, linkKeyId, linkedKeyIds } = opened;
        // Key epochs (iocane/3 spec §4.7, §4.11): a retired epoch is a replay
        // of a rotated-away data key, e.g. by a former member. Refuse it
        // outright. A new epoch is a rekey made elsewhere, linked or not: core
        // opens only with the password (a password slot can't be forged
        // without it), which re-anchors this device, so accept it, retire the
        // previous epoch and pin the new link key. (An X-Wing unlock would
        // have to refuse "new-unlinked".)
        const known = record?.epoch
            ? {
                  current: record.epoch,
                  retired: record.retiredEpochs || [],
                  linkKeyId: record.linkKeyId,
                  retiredLinkKeyIds: record.retiredLinkKeyIds || []
              }
            : null;
        if (v3.assessOpenedEpoch(known, opened) === "retired") {
            if (pendingKey) pendingKey.destroy();
            throw formatCError(
                "KEY_EPOCH_REPLAYED",
                "This vault file uses an encryption key that was already replaced. It may be an old copy served on purpose: it was not opened.",
                { fileId }
            );
        }
        try {
            if (record && seq < record.seq && hooks.onRollback) {
                await hooks.onRollback({ fileId, seq, lastSeq: record.seq });
            }
            if (hooks.setVaultRecord) {
                await hooks.setVaultRecord(
                    fileId,
                    nextVaultRecord(record, {
                        seq,
                        kdf: session.kdf,
                        epoch: epochId,
                        linkKeyId,
                        linkedKeyIds
                    })
                );
            }
        } catch (err) {
            if (pendingKey) pendingKey.destroy();
            throw err;
        }
        if (pendingKey) setFormatCPasswordKey(credentials.id, pendingKey);
        const decompressed = await decompress(bytesToBase64(plaintext));
        const history = historyStringToArray(decompressed, VaultFormatID.C);
        setFormatCSession(credentials.id, {
            session,
            password: masterPassword,
            vaultID: vaultIDFromHistory(history)
        });
        return history;
    }

    static vaultFromMergedHistories(base: History, incoming: History): Vault {
        const baseRaw = JSON.parse(base[0]) as FormatBVault;
        const incomingRaw = JSON.parse(incoming[0]) as FormatBVault;
        const merged = mergeRawVaults(baseRaw, incomingRaw);
        const vault = new Vault();
        vault._format = new VaultFormatC(merged);
        return vault;
    }

    getFormat() {
        return VaultFormatC;
    }

    getHistory(): History {
        const hist = super.getHistory();
        hist.format = VaultFormatID.C;
        return hist;
    }
}
