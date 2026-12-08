/**
 * Generate a UUID (RFC 9562 version 4) from crypto.getRandomValues, which
 * React Native gets from react-native-get-random-values (Hermes has no
 * crypto.randomUUID)
 * @returns A random UUID v4 string
 */
function generateUUID(): string {
    const bytes = new Uint8Array(16);
    globalThis.crypto.getRandomValues(bytes);
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
    return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(
        16,
        20
    )}-${hex.slice(20)}`;
}

export function getRNGResources() {
    return {
        "rng/v1/uuid": generateUUID
    };
}
