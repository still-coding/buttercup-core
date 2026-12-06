import {
    Credentials,
    TextDatasource,
    Vault,
    VaultFormatC,
    allowFormatCCreation,
    setFormatCHooks
} from "../../source/index.web.js";

describe("Format C (web)", function () {
    this.timeout(30000);

    beforeEach(function () {
        setFormatCHooks({ kdfProfile: { m: 19456, t: 2, p: 1 } });
    });

    afterEach(function () {
        setFormatCHooks();
    });

    it("saves and loads an iocane/3 vault", async function () {
        const vault = Vault.createWithDefaults(VaultFormatC);
        vault.findGroupsByTitle("General")[0].createEntry("Web").setProperty("password", "s3cret");
        const tds = new TextDatasource(Credentials.fromDatasource({ type: "text" }, "pw"));
        const creds = Credentials.fromPassword("pw");
        allowFormatCCreation(creds.id);
        const content = await tds.save(vault.format.getHistory(), creds);
        expect(content.indexOf("b~>buttercup/c")).to.equal(0);
        tds.setContent(content);
        const { Format, history } = await tds.load(Credentials.fromPassword("pw"));
        expect(Format).to.equal(VaultFormatC);
        const loaded = Vault.createFromHistory(history, Format);
        const [entry] = loaded.findEntriesByProperty("title", "Web");
        expect(entry.getProperty("password")).to.equal("s3cret");
    });
});
