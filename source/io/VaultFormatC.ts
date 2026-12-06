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
    getFormatCHooks,
    getFormatCSession,
    getV3,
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
        if (entry && entry.session.isValid && entry.vaultID === vaultID) {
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
                entry.session = await v3.rekey(entry.session, {
                    password: { password: masterPassword }
                });
                entry.password = masterPassword;
            }
            data = v3.sealWithSession(entry.session, plaintext);
        } else {
            const hooks = getFormatCHooks();
            const created = await v3.createContainer(plaintext, {
                password: { password: masterPassword },
                kdf: hooks.kdfProfile || v3.ARGON2_PROFILES.standard,
                contentType: FORMAT_C_CONTENT_TYPE
            });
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
        let opened: { plaintext: Uint8Array; session: any; seq: number; fileId: string } = null;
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
            opened = await v3.openContainer(
                data,
                { type: "password", password: masterPassword },
                // policy decided above: allow exactly the inspected parameters
                { maxKdf: info.kdf, expectedContentType: FORMAT_C_CONTENT_TYPE }
            );
        }
        const { plaintext, session, seq, fileId } = opened;
        if (record && seq < record.seq && hooks.onRollback) {
            await hooks.onRollback({ fileId, seq, lastSeq: record.seq });
        }
        if (hooks.setVaultRecord) {
            await hooks.setVaultRecord(fileId, {
                seq: Math.max(seq, record ? record.seq : 0),
                kdf: session.kdf
            });
        }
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
