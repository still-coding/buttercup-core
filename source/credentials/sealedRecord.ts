import { Layerr } from "layerr";
import { Credentials } from "./Credentials.js";
import { credentialsAllowsPurpose, getCredentials } from "./memory/credentials.js";
import { getMasterPassword } from "./memory/password.js";
import {
    getFormatCFileID,
    getFormatCHooks,
    getFormatCPasswordKey,
    getFormatCSession,
    getV3,
    setFormatCPasswordKey
} from "../io/formatC/sessions.js";
import { base64ToBytes, bytesToBase64 } from "../tools/encoding.js";

/**
 * Prefix of a source record sealed in an iocane/3 container with the vault's
 * own password key (iocane/3 spec §4.12): guessing the master password through
 * the record costs one Argon2id run with the vault's parameters, the same as
 * guessing it through the vault file (audit 2026-12-08, finding 1).
 */
export const SEALED_RECORD_PREFIX = "v3\n";

/** iocane/3 content type of a sealed source record */
export const SOURCE_RECORD_CONTENT_TYPE = "buttercup-source-record";

export function isSealedRecord(record: unknown): boolean {
    return typeof record === "string" && record.startsWith(SEALED_RECORD_PREFIX);
}

/**
 * Should these (unlocked) credentials be stored as a sealed record? Yes while
 * a format-C vault is open with them.
 */
export function usesSealedRecord(credentials: Credentials): boolean {
    return !!getFormatCFileID(credentials.id);
}

/**
 * Seal source credentials with the password key of their open format-C vault.
 * No Argon2 run when the key is held (the usual case); otherwise one run with
 * the vault's parameters and a fresh salt (e.g. right after a password
 * change, until the rekeyed vault is written).
 */
export async function sealSourceRecord(credentials: Credentials): Promise<string> {
    if (credentialsAllowsPurpose(credentials.id, Credentials.PURPOSE_SECURE_EXPORT) !== true) {
        throw new Error("Credential purposes don't allow for secure exports");
    }
    const v3 = getV3();
    const masterPassword = getMasterPassword(credentials.id);
    if (typeof masterPassword !== "string") {
        throw new Error("Cannot seal source record: master password was not set or is invalid");
    }
    let key = getFormatCPasswordKey(credentials.id);
    if (!key) {
        const entry = getFormatCSession(credentials.id);
        const kdf = entry?.session?.isValid
            ? entry.session.kdf
            : getFormatCHooks().kdfProfile || v3.ARGON2_PROFILES.standard;
        key = await v3.newPasswordKey(masterPassword, kdf);
        setFormatCPasswordKey(credentials.id, key);
    }
    const { data } = getCredentials(credentials.id);
    const { data: sealed } = await v3.createContainer(
        new TextEncoder().encode(JSON.stringify(data)),
        { password: { key }, contentType: SOURCE_RECORD_CONTENT_TYPE }
    );
    return `${SEALED_RECORD_PREFIX}${bytesToBase64(sealed)}`;
}

/**
 * Open a sealed source record: one Argon2id run, whose password key is
 * returned for opening the vault file without a second run.
 * @throws WRONG_CREDENTIALS (iocane V3Error) on a wrong password
 */
export async function openSourceRecord(
    record: string,
    masterPassword: string
): Promise<{ credentials: Credentials; key: any }> {
    const v3 = getV3();
    const hooks = getFormatCHooks();
    const data = base64ToBytes(record.slice(SEALED_RECORD_PREFIX.length));
    // The record is local, but a tampered one must not run Argon2 beyond the
    // device ceiling unasked. The record takes the vault's KDF, so a vault the
    // user accepted above the ceiling has a record above it too: ask the same
    // question as for the file (re-check 2026-12-08, R2), never refuse silently.
    const limit = hooks.maxKdf || v3.DEVICE_KDF_LIMITS.desktop;
    const { kdf } = v3.inspectContainer(data);
    let maxKdf = limit;
    if (kdf.m > limit.m || kdf.t > limit.t || kdf.p > limit.p) {
        const confirmed = hooks.confirmKdf
            ? await hooks.confirmKdf({ kdf, reason: "device-limit", previous: null })
            : false;
        if (!confirmed) {
            throw new Layerr(
                { info: { code: "KDF_LIMIT_EXCEEDED", kdf, reason: "device-limit" } },
                `Vault key derivation settings (Argon2id m=${kdf.m} KiB, t=${kdf.t}, p=${kdf.p}) were not accepted`
            );
        }
        maxKdf = { m: kdf.m, t: kdf.t, p: kdf.p };
    }
    const key = await v3.derivePasswordKey(data, masterPassword, { maxKdf });
    try {
        const { plaintext } = await v3.openContainer(
            data,
            { type: "password-key", key },
            { expectedContentType: SOURCE_RECORD_CONTENT_TYPE }
        );
        const credentials = Credentials.fromDecryptedContent(
            new TextDecoder().decode(plaintext),
            masterPassword
        );
        return { credentials, key };
    } catch (err) {
        key.destroy();
        throw err;
    }
}
