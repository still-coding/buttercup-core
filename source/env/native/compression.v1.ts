import { gzip, ungzip } from "pako";

function bytesToBinaryString(bytes: Uint8Array): string {
    let output = "";
    for (let i = 0; i < bytes.length; i += 1) {
        output += String.fromCharCode(bytes[i]);
    }
    return output;
}

function binaryStringToBytes(text: string): Uint8Array {
    const output = new Uint8Array(text.length);
    for (let i = 0; i < text.length; i += 1) {
        output[i] = text.charCodeAt(i);
    }
    return output;
}

/**
 * Compress text using GZIP
 * @param text The text to compress
 * @returns Compressed text
 */
function compress(text: string): string {
    return bytesToBinaryString(gzip(text, { level: 9 }));
}

/**
 * Decompress a compressed string (GZIP)
 * @param text The compressed text
 * @returns Decompressed text
 */
function decompress(text: string): string {
    return new TextDecoder().decode(ungzip(binaryStringToBytes(text)));
}

export function getCompressionResources() {
    return {
        "compression/v1/compressText": compress,
        "compression/v1/decompressText": decompress
    };
}
