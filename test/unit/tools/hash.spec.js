import { expect } from "chai";
import { Credentials, TextDatasource } from "../../../dist/node/index.js";

describe("tools/hash", function () {
    it("preserves Unicode datasource IDs", function () {
        const datasource = new TextDatasource(
            Credentials.fromDatasource({ type: "text", content: "pässwörd-🔐" }, "test")
        );
        expect(datasource.getID()).to.equal(
            "3910cc944c6f244b66320dad43b2e7e92f97e74816ceeee2f0623c0439c346bc"
        );
    });
});
