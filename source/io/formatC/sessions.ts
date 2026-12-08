import { Layerr } from "layerr";
import { getSharedAppEnv } from "../../env/appEnv.js";
import { VaultFormatID } from "../../types.js";

/** Retired key epochs (and link key ids) remembered per file (oldest dropped first) */
const MAX_RETIRED_EPOCHS = 64;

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
    /** Current key epoch (iocane/3 epochId, changes on every rekey) */
    epoch?: string;
    /** Key epochs replaced by a rekey: a file in one of these is refused */
    retiredEpochs?: string[];
    /**
     * Link key id of the current epoch (iocane/3 spec §4.11): the anchor a
     * new epoch's link chain must reach
     */
    linkKeyId?: string;
    /**
     * Link key ids of superseded epochs: the ancestors on every accepted link
     * chain and the epochs this device retired. A file whose own link key id
     * is listed is refused, even if this device never opened that epoch
     * (iocane/3 spec §4.11, skipped epochs)
     */
    retiredLinkKeyIds?: string[];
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
    /**
     * Link each rekey this device makes to the previous key epoch (iocane/3
     * format version 2, spec §4.11). Default false. Only readers with iocane
     * 5.6+ open version-2 files: turn this on once every app that opens the
     * vault has been updated. A vault that is already version 2 keeps linking.
     */
    writeEpochLinks?: boolean;
    /**
     * Called when a vault source has loaded its file, before it counts as
     * unlocked (nothing has been written yet). fileId is the format-C file id,
     * or null for formats A/B. Throwing aborts the unlock: use it to refuse a
     * vault that was upgraded to format C but now reads as an older format,
     * or whose file id changed (another file put in its place).
     */
    checkLoadedVault?: (info: {
        sourceID: string;
        formatID: VaultFormatID;
        fileId: string | null;
    }) => void | Promise<void>;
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
    /**
     * Key epoch change made by this device (rekey or new file) that becomes
     * part of the vault record once the write succeeds
     */
    pendingEpoch?: { current: string; retire: string[] };
}

const __sessions = new Map<string, FormatCSessionEntry>();
// Password keys (iocane/3 spec §4.12) per credentials instance: one Argon2id
// result for the vault file and the device's stored source record
const __passwordKeys = new Map<string, any>();
const __creationAllowed = new Set<string>();

/**
 * Allow the next format-C save with these credentials to start a NEW file
 * (new file id, save counter 0). Needed only when creating a vault or
 * converting one to format C; any other save without an open session is
 * refused, so rollback and key-epoch history is never reset silently.
 * VaultSource.convert() and new vault creation call this themselves.
 */
export function allowFormatCCreation(credentialsID: string): void {
    __creationAllowed.add(credentialsID);
}

export function consumeFormatCCreation(credentialsID: string): boolean {
    return __creationAllowed.delete(credentialsID);
}

function withRetired(list: string[], add: Array<string | undefined>, current: string): string[] {
    const out = list.filter((epoch) => epoch !== current);
    for (const epoch of add) {
        if (epoch && epoch !== current && !out.includes(epoch)) out.push(epoch);
    }
    return out.slice(-MAX_RETIRED_EPOCHS);
}

/** Password key held for some credentials (valid only), or null */
/**
 * The Argon2id password key of an open format C vault (by its datasource
 * credentials id), or null. Owned by core: use it only to seal, never
 * destroy it; it is destroyed when the vault locks or its password changes.
 */
export function getFormatCPasswordKey(credentialsID: string): any {
    const key = __passwordKeys.get(credentialsID);
    return key && key.isValid ? key : null;
}

/** Hold a password key for some credentials (destroys the one it replaces) */
export function setFormatCPasswordKey(credentialsID: string, key: any): void {
    const previous = __passwordKeys.get(credentialsID);
    if (previous && previous !== key) previous.destroy();
    __passwordKeys.set(credentialsID, key);
}

function clearFormatCPasswordKey(credentialsID: string): void {
    const key = __passwordKeys.get(credentialsID);
    if (key) key.destroy();
    __passwordKeys.delete(credentialsID);
}

/** The record after accepting an opened or written file in epoch `epoch` */
export function nextVaultRecord(
    record: FormatCVaultRecord | null,
    update: {
        seq: number;
        kdf: FormatCKdfParams;
        epoch: string;
        linkKeyId?: string;
        /** The accepted file's verified chain (oldest first, ending with linkKeyId) */
        linkedKeyIds?: string[];
        retire?: string[];
    }
): FormatCVaultRecord {
    const retire = [...(update.retire || [])];
    const epochChanged = !!record?.epoch && record.epoch !== update.epoch;
    if (epochChanged) retire.push(record.epoch);
    const retireLinks = [
        ...(update.linkedKeyIds || []).slice(0, -1),
        ...(epochChanged && record.linkKeyId ? [record.linkKeyId] : [])
    ];
    const retiredLinkKeyIds = update.linkKeyId
        ? withRetired(record?.retiredLinkKeyIds || [], retireLinks, update.linkKeyId)
        : record?.retiredLinkKeyIds || [];
    return {
        seq: Math.max(update.seq, record ? record.seq : 0),
        kdf: update.kdf,
        epoch: update.epoch,
        retiredEpochs: withRetired(record?.retiredEpochs || [], retire, update.epoch),
        ...(update.linkKeyId ? { linkKeyId: update.linkKeyId } : {}),
        ...(retiredLinkKeyIds.length > 0 ? { retiredLinkKeyIds } : {})
    };
}

/**
 * Record a successful write (call after the datasource saved): the save
 * counter, and any key epoch change this device made (rekey or new file).
 */
export async function commitFormatCWrite(credentialsID: string): Promise<void> {
    const entry = __sessions.get(credentialsID);
    if (!entry || !entry.session?.isValid) return;
    const hooks = getFormatCHooks();
    const pending = entry.pendingEpoch;
    entry.pendingEpoch = undefined;
    if (!hooks.setVaultRecord) return;
    const fileId = entry.session.fileId;
    const record = hooks.getVaultRecord ? await hooks.getVaultRecord(fileId) : null;
    await hooks.setVaultRecord(
        fileId,
        nextVaultRecord(record, {
            seq: entry.session.seq,
            kdf: entry.session.kdf,
            epoch: entry.session.epochId,
            linkKeyId: entry.session.linkKeyId,
            retire: pending?.retire
        })
    );
}

/** File id of the format-C file opened with these credentials, if any */
export function getFormatCFileID(credentialsID: string): string | null {
    const entry = __sessions.get(credentialsID);
    return entry && entry.session?.isValid ? entry.session.fileId : null;
}

export function formatCError(code: string, message: string, info: object = {}): Layerr {
    return new Layerr({ info: { code, ...info } }, message);
}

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
    clearFormatCPasswordKey(credentialsID);
}

/**
 * Move a session to new credentials (master password change). The next save
 * notices the different password and rekeys (new DEK) before sealing. The
 * password key belongs to the old password and is destroyed, not moved.
 */
export function transferFormatCSession(fromCredentialsID: string, toCredentialsID: string): void {
    clearFormatCPasswordKey(fromCredentialsID);
    const entry = __sessions.get(fromCredentialsID);
    if (!entry) return;
    __sessions.delete(fromCredentialsID);
    __sessions.set(toCredentialsID, entry);
}

/** The iocane v3 API from the app environment (node or web build) */
export function getV3(): any {
    return getSharedAppEnv().getProperty("crypto/v3/api");
}
