import { getSharedAppEnv } from "../../env/appEnv.js";

export interface FormatCKdfParams {
    /** Memory in KiB */
    m: number;
    /** Passes */
    t: number;
    /** Lanes */
    p: number;
}

/** What an application remembers about a format-C vault it has opened (per file id) */
export interface FormatCVaultRecord {
    /** Highest authenticated save counter seen */
    seq: number;
    /** KDF parameters at the last successful open */
    kdf: FormatCKdfParams;
}

export type FormatCKdfConfirmReason = "device-limit" | "increased";

/**
 * Application hooks for format-C (iocane/3) vaults. All optional: without
 * hooks, vaults are created with the standard Argon2 profile, KDF parameters
 * above the desktop ceiling are refused, and rollback is not tracked.
 */
export interface FormatCHooks {
    /** Argon2id parameters for newly created vaults (default: ARGON2_PROFILES.standard) */
    kdfProfile?: FormatCKdfParams;
    /** Device ceiling for KDF parameters read from a file (default: DEVICE_KDF_LIMITS.desktop) */
    maxKdf?: FormatCKdfParams;
    /** Load the record for a file id (rollback + KDF increase detection) */
    getVaultRecord?: (
        fileId: string
    ) => FormatCVaultRecord | null | Promise<FormatCVaultRecord | null>;
    /** Persist the record for a file id */
    setVaultRecord?: (fileId: string, record: FormatCVaultRecord) => void | Promise<void>;
    /**
     * Ask the user whether to run Argon2 with parameters above the device
     * ceiling ("device-limit") or above those seen last time ("increased").
     * Without this hook, "device-limit" is refused and "increased" allowed.
     */
    confirmKdf?: (info: {
        kdf: FormatCKdfParams;
        reason: FormatCKdfConfirmReason;
        previous: FormatCKdfParams | null;
    }) => boolean | Promise<boolean>;
    /**
     * Called when an opened vault has a lower save counter than one seen
     * before: an older copy is being served (sync conflict, or an attempt to
     * roll back e.g. a revocation). Warn the user. Throwing aborts the open.
     */
    onRollback?: (info: { fileId: string; seq: number; lastSeq: number }) => void | Promise<void>;
}

let __hooks: FormatCHooks = {};

/**
 * Configure application hooks for format-C vaults
 * @param hooks The hooks (replaces any previously set)
 */
export function setFormatCHooks(hooks: FormatCHooks = {}): void {
    __hooks = { ...hooks };
}

export function getFormatCHooks(): FormatCHooks {
    return __hooks;
}

// Opened sessions (keys stay inside iocane's opaque session), per credentials
// instance, so saves don't re-run Argon2. Cleared on lock.
export interface FormatCSessionEntry {
    session: any;
    password: string;
    vaultID: string;
}

const __sessions = new Map<string, FormatCSessionEntry>();

export function getFormatCSession(credentialsID: string): FormatCSessionEntry | null {
    return __sessions.get(credentialsID) || null;
}

export function setFormatCSession(credentialsID: string, entry: FormatCSessionEntry): void {
    __sessions.set(credentialsID, entry);
}

/**
 * Forget the opened session for some credentials (call on lock)
 * @param credentialsID The credentials ID
 */
export function clearFormatCSession(credentialsID: string): void {
    __sessions.delete(credentialsID);
}

/**
 * Move a session to new credentials (master password change). The next save
 * notices the different password and rekeys (new DEK) before sealing.
 */
export function transferFormatCSession(fromCredentialsID: string, toCredentialsID: string): void {
    const entry = __sessions.get(fromCredentialsID);
    if (!entry) return;
    __sessions.delete(fromCredentialsID);
    __sessions.set(toCredentialsID, entry);
}

/** The iocane v3 API from the app environment (node or web build) */
export function getV3(): any {
    return getSharedAppEnv().getProperty("crypto/v3/api");
}
