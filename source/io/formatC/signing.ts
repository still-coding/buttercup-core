const BUTTERCUP_SIGNATURE = "b~>buttercup/c";

export function getSignature(): string {
    return BUTTERCUP_SIGNATURE;
}

export function hasValidSignature(text: string): boolean {
    return typeof text === "string" && text.indexOf(BUTTERCUP_SIGNATURE) === 0;
}

export function sign(text: string): string {
    return hasValidSignature(text) ? text : BUTTERCUP_SIGNATURE + text;
}

export function stripSignature(text: string): string {
    return text.substring(BUTTERCUP_SIGNATURE.length);
}

/**
 * Check if vault contents are an encrypted format-C vault: the signature
 * followed by canonical-looking base64 of an IOC3 container
 */
export function vaultContentsEncrypted(contents: string): boolean {
    return hasValidSignature(contents) && /^[A-Za-z0-9+/]+={0,2}$/.test(stripSignature(contents));
}
