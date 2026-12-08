import { randomUUID } from "crypto";

/**
 * Generate a UUID
 * @returns A random UUID v4 string
 */
function generateUUID(): string {
    return randomUUID();
}

export function getRNGResources() {
    return {
        "rng/v1/uuid": generateUUID
    };
}
