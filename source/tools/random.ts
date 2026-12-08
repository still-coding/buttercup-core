/**
 * Uniformly random string over an alphabet (at most 256 characters), using
 * the platform's cryptographic random source and rejection sampling, so every
 * character is equally likely.
 */
export function secureRandomString(
    length: number,
    alphabet: string,
    getRandomValues: (array: Uint8Array) => Uint8Array = (array) =>
        globalThis.crypto.getRandomValues(array)
): string {
    const size = alphabet.length;
    if (!Number.isInteger(length) || length < 0) throw new Error("Invalid length");
    if (size < 2 || size > 256) throw new Error("Alphabet must have 2-256 characters");
    // Largest multiple of `size` not above 256: bytes at or past it are dropped
    const limit = 256 - (256 % size);
    let output = "";
    while (output.length < length) {
        const bytes = getRandomValues(new Uint8Array(Math.max(16, (length - output.length) * 2)));
        for (const byte of bytes) {
            if (byte >= limit) continue;
            output += alphabet[byte % size];
            if (output.length === length) break;
        }
    }
    return output;
}
