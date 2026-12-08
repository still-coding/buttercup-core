import { expect } from "chai";
import { secureRandomString } from "../../../dist/node/tools/random.js";

const ALPHABET =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789~-_=+[]{}|;:,.<>?!@#$%^&*()";

describe("secureRandomString (audit 2026-12-08, finding 5)", function () {
    it("returns strings of the requested length from the alphabet", function () {
        const value = secureRandomString(48, ALPHABET);
        expect(value).to.have.lengthOf(48);
        for (const char of value) expect(ALPHABET).to.include(char);
    });

    it("differs between calls and is not one repeated character", function () {
        const a = secureRandomString(48, ALPHABET);
        const b = secureRandomString(48, ALPHABET);
        expect(a).to.not.equal(b);
        expect(new Set(a).size).to.be.above(10);
    });

    it("drops bytes that would bias the result", function () {
        // 3-character alphabet: 255 is past the largest multiple of 3 (255) and is dropped
        const values = [255, 0, 1, 2, 254];
        const fake = (array) => {
            array.fill(255);
            values.forEach((v, i) => (array[i] = v));
            return array;
        };
        expect(secureRandomString(4, "abc", fake)).to.equal("abcc");
    });
});
