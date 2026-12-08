import { expect } from "chai";
import { Credentials, TextDatasource } from "../../../dist/node/index.js";
import { hashHistory } from "../../../dist/node/tools/hash.js";

describe("tools/hash", function () {
    it("matches legacy hash.js vectors", function () {
        expect(hashHistory([""])).to.equal(
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        expect(hashHistory(["abc"])).to.equal(
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        expect(hashHistory(["vault", "history"])).to.equal(
            "e038ff44c0caa87e1901e1a316d1f02127fa57f9b14bedb3eca2fdce58995c11"
        );
    });

    it("preserves Unicode datasource IDs", function () {
        const datasource = new TextDatasource(
            Credentials.fromDatasource({ type: "text", content: "pässwörd-🔐" }, "test")
        );
        expect(datasource.getID()).to.equal(
            "3910cc944c6f244b66320dad43b2e7e92f97e74816ceeee2f0623c0439c346bc"
        );
    });
});
