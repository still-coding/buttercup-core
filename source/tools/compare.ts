/**
 * Compare two strings without an early exit on the first difference (the
 * length is not hidden)
 */
export function constantTimeEqual(a: string, b: string): boolean {
    if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i += 1) {
        diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    }
    return diff === 0;
}
