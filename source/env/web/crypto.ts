import { createAdapter, v3 } from "iocane/web";
import { CRYPTO_PBKDF2_ROUNDS, CRYPTO_RANDOM_STRING_CHARS } from "../core/constants.js";
import { secureRandomString } from "../../tools/random.js";

let __derivationRoundsOverride = CRYPTO_PBKDF2_ROUNDS;

function decryptData(data: string | ArrayBuffer, password): Promise<string | ArrayBuffer> {
    return createAdapter().decrypt(data, password);
}

function encryptData(data: string | ArrayBuffer, password): Promise<string | ArrayBuffer> {
    const adapter = createAdapter();
    if (__derivationRoundsOverride > 0) {
        adapter.setDerivationRounds(__derivationRoundsOverride);
    }
    return adapter.encrypt(data, password);
}

export function getCryptoResources() {
    return {
        "crypto/v2/decryptBuffer": decryptData,
        "crypto/v2/encryptBuffer": encryptData,
        "crypto/v1/decryptText": decryptData,
        "crypto/v1/encryptText": encryptData,
        "crypto/v1/randomString": randomString,
        "crypto/v1/setDerivationRounds": setDerivationRounds,
        "crypto/v3/api": v3
    };
}

// Was a constant string (array never filled): audit 2026-12-08, finding 5
function randomString(length: number): Promise<string> {
    return Promise.resolve().then(() => secureRandomString(length, CRYPTO_RANDOM_STRING_CHARS));
}

function setDerivationRounds(rounds: number = null) {
    __derivationRoundsOverride = !rounds ? CRYPTO_PBKDF2_ROUNDS : rounds;
}
