import { getSharedAppEnv } from "../../../source/index.web.js";

describe("appEnv", function () {
    describe("crypto/v1/randomString (audit 2026-12-08, finding 5)", function () {
        const randomString = getSharedAppEnv().getProperty("crypto/v1/randomString");

        it("returns different, non-constant strings", async function () {
            const [a, b] = await Promise.all([randomString(48), randomString(48)]);
            expect(a).to.have.lengthOf(48);
            expect(a).to.not.equal(b);
            expect(new Set(a).size).to.be.above(10);
        });
    });

    describe("rng/v1/uuid", function () {
        const uuid = getSharedAppEnv().getProperty("rng/v1/uuid");

        it("returns distinct version 4 UUIDs", function () {
            const ids = Array.from({ length: 200 }, () => uuid());
            for (const id of ids) {
                expect(id).to.match(
                    /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/
                );
            }
            expect(new Set(ids).size).to.equal(ids.length);
        });
    });

    describe("compression", function () {
        describe("v1", function () {
            const compress = getSharedAppEnv().getProperty("compression/v1/compressText");
            const decompress = getSharedAppEnv().getProperty("compression/v1/decompressText");

            it("can compress and decompress text", function () {
                const compressed = compress("this is\nsome text! ");
                const decompressed = decompress(compressed);
                expect(decompressed).to.equal("this is\nsome text! ");
            });

            it("can compress and decompress special characters", function () {
                const compressed = compress("ატრიბუტი\nความคุ้มค่า");
                const decompressed = decompress(compressed);
                expect(decompressed).to.equal("ატრიბუტი\nความคุ้มค่า");
            });
        });

        describe("v2", function () {
            const compress = getSharedAppEnv().getProperty("compression/v2/compressText");
            const decompress = getSharedAppEnv().getProperty("compression/v2/decompressText");

            it("can compress and decompress text", async function () {
                const compressed = await compress("this is\nsome text! ");
                const decompressed = await decompress(compressed);
                expect(decompressed).to.equal("this is\nsome text! ");
            });

            it("can compress and decompress special characters", async function () {
                const compressed = await compress("ატრიბუტი\nความคุ้มค่า");
                const decompressed = await decompress(compressed);
                expect(decompressed).to.equal("ატრიბუტი\nความคุ้มค่า");
            });
        });
    });
});
