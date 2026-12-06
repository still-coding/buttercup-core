import { expect } from "chai";
import { readFileSync, writeFileSync } from "fs";
import { fileSync } from "tmp";
import { v3 } from "iocane";
import { __setArgon2idImplementationUncheckedForTesting as setUncheckedArgon } from "iocane/dist/v3/kdf.js";
import {
    Credentials,
    FileDatasource,
    TextDatasource,
    Vault,
    VaultFormatB,
    VaultFormatC,
    VaultFormatID,
    VaultManager,
    VaultSource,
    detectFormat,
    setDefaultFormat,
    setFormatCHooks
} from "../../dist/node/index.js";

const SIGNATURE = "b~>buttercup/c";
const TEST_KDF = { m: 19456, t: 2, p: 1 };

const containerOf = (content) =>
    new Uint8Array(Buffer.from(content.slice(SIGNATURE.length), "base64"));
const inspect = (content) => v3.inspectContainer(containerOf(content));

function createSampleVault(Format = VaultFormatC) {
    const vault = Vault.createWithDefaults(Format);
    vault
        .findGroupsByTitle("General")[0]
        .createEntry("Login")
        .setProperty("username", "user")
        .setProperty("password", "passw0rd");
    return vault;
}

function loginPassword(vault) {
    const [entry] = vault.findEntriesByProperty("title", "Login");
    return entry.getProperty("password");
}

async function createFileSource(path, password = "test") {
    const creds = Credentials.fromDatasource({ type: "file", path }, password);
    const source = new VaultSource("Format C test", "file", await creds.toSecureString());
    const manager = new VaultManager({ autoUpdate: false });
    await manager.addSource(source);
    return source;
}

describe("Format C (iocane/3)", function () {
    this.timeout(30000);

    beforeEach(function () {
        setFormatCHooks({ kdfProfile: TEST_KDF });
        this.path = fileSync().name;
    });

    afterEach(function () {
        setFormatCHooks();
        setDefaultFormat();
        setUncheckedArgon(null);
    });

    it("saves and loads through a datasource", async function () {
        const vault = createSampleVault();
        const fds = new FileDatasource(
            Credentials.fromDatasource({ type: "file", path: this.path }, "test")
        );
        await fds.save(vault.format.getHistory(), Credentials.fromPassword("test"));
        const content = readFileSync(this.path, "utf8");
        expect(content.startsWith(SIGNATURE)).to.be.true;
        expect(VaultFormatC.isEncrypted(content)).to.be.true;
        expect(VaultFormatB.isEncrypted(content)).to.be.false;
        expect(detectFormat(content)).to.equal(VaultFormatC);
        const info = inspect(content);
        expect(info.kdf).to.deep.equal(TEST_KDF);
        expect(info.contentType).to.equal("buttercup-vault");
        expect(info.seq).to.equal(0);
        const { Format, history } = await fds.load(Credentials.fromPassword("test"));
        expect(Format).to.equal(VaultFormatC);
        expect(history.format).to.equal(VaultFormatID.C);
        const loaded = Vault.createFromHistory(history, Format);
        expect(loaded.id).to.equal(vault.id);
        expect(loginPassword(loaded)).to.equal("passw0rd");
    });

    it("rejects a wrong password", async function () {
        const tds = new TextDatasource(Credentials.fromDatasource({ type: "text" }, "test"));
        const content = await tds.save(
            createSampleVault().format.getHistory(),
            Credentials.fromPassword("test")
        );
        tds.setContent(content);
        let error = null;
        try {
            await tds.load(Credentials.fromPassword("nope"));
        } catch (err) {
            error = err;
        }
        expect(error).to.be.an("error");
        expect(error.code).to.equal("WRONG_CREDENTIALS");
    });

    describe("through a vault source", function () {
        beforeEach(async function () {
            // Start from a format-B vault file, as existing users will
            const vault = createSampleVault(VaultFormatB);
            const fds = new FileDatasource(
                Credentials.fromDatasource({ type: "file", path: this.path }, "test")
            );
            await fds.save(vault.format.getHistory(), Credentials.fromPassword("test"));
            this.source = await createFileSource(this.path);
            await this.source.unlock(Credentials.fromPassword("test"));
        });

        it("converts B -> C, keeping the data", async function () {
            await this.source.convert(VaultFormatID.C);
            await this.source.write();
            const content = readFileSync(this.path, "utf8");
            expect(content.startsWith(SIGNATURE)).to.be.true;
            await this.source.lock();
            await this.source.unlock(Credentials.fromPassword("test"));
            expect(this.source.vault.format.getFormat()).to.equal(VaultFormatC);
            expect(loginPassword(this.source.vault)).to.equal("passw0rd");
        });

        it("refuses converting C -> C", async function () {
            await this.source.convert(VaultFormatID.C);
            let error = null;
            try {
                await this.source.convert(VaultFormatID.C);
            } catch (err) {
                error = err;
            }
            expect(error).to.be.an("error");
        });

        it("re-seals without Argon2, incrementing the save counter", async function () {
            await this.source.convert(VaultFormatID.C);
            await this.source.write();
            const first = inspect(readFileSync(this.path, "utf8"));
            let argonCalls = 0;
            setUncheckedArgon(async () => {
                argonCalls += 1;
                throw new Error("Argon2 must not run on re-save");
            });
            this.source.vault.findGroupsByTitle("General")[0].createEntry("Another");
            await this.source.save();
            const second = inspect(readFileSync(this.path, "utf8"));
            expect(argonCalls).to.equal(0);
            expect(second.fileId).to.equal(first.fileId);
            expect(second.seq).to.equal(first.seq + 1);
        });

        it("rekeys on master password change (same file, old password revoked)", async function () {
            await this.source.convert(VaultFormatID.C);
            await this.source.write();
            const before = inspect(readFileSync(this.path, "utf8"));
            await this.source.changeMasterPassword("test", "n3w-password");
            const content = readFileSync(this.path, "utf8");
            const after = inspect(content);
            expect(after.fileId).to.equal(before.fileId);
            expect(after.seq).to.be.above(before.seq);
            await this.source.lock();
            let error = null;
            try {
                await this.source.unlock(Credentials.fromPassword("test"));
            } catch (err) {
                error = err;
            }
            expect(error, "old password must fail").to.be.an("error");
            const newSource = await createFileSource(this.path, "n3w-password");
            await newSource.unlock(Credentials.fromPassword("n3w-password"));
            expect(loginPassword(newSource.vault)).to.equal("passw0rd");
        });

        it("falls back to a full open when another device rekeyed the file", async function () {
            await this.source.convert(VaultFormatID.C);
            await this.source.write();
            // Another device adds a recipient (rekey: new data key, same password)
            const remote = await v3.openContainer(containerOf(readFileSync(this.path, "utf8")), {
                type: "password",
                password: "test"
            });
            const rekeyed = await v3.rekey(remote.session, {
                password: { password: "test" },
                addRecipients: [{ publicKey: v3.generateXWingKeyPair().publicKey, role: "device" }]
            });
            const sealed = v3.sealWithSession(rekeyed, remote.plaintext);
            writeFileSync(this.path, SIGNATURE + Buffer.from(sealed).toString("base64"));
            // Our save re-reads the remote, merges and writes with the NEW key epoch
            this.source.vault.findGroupsByTitle("General")[0].createEntry("Local change");
            await this.source.save();
            const content = readFileSync(this.path, "utf8");
            const info = inspect(content);
            expect(info.seq).to.equal(2);
            expect(info.slots.map((slot) => slot.type)).to.deep.equal(["password", "xwing-d10"]);
            const reopened = await createFileSource(this.path);
            await reopened.unlock(Credentials.fromPassword("test"));
            expect(reopened.vault.findEntriesByProperty("title", "Local change")).to.have.lengthOf(
                1
            );
        });

        it("forgets the session on lock and re-derives on unlock", async function () {
            await this.source.convert(VaultFormatID.C);
            await this.source.write();
            await this.source.lock();
            await this.source.unlock(Credentials.fromPassword("test"));
            this.source.vault.findGroupsByTitle("General")[0].createEntry("After relock");
            await this.source.save();
            expect(inspect(readFileSync(this.path, "utf8")).seq).to.equal(1);
        });
    });

    describe("hooks", function () {
        beforeEach(async function () {
            const tds = new TextDatasource(Credentials.fromDatasource({ type: "text" }, "test"));
            const credentials = Credentials.fromPassword("test");
            const history = createSampleVault().format.getHistory();
            this.v0 = await tds.save(history, credentials);
            this.v1 = await tds.save(history, credentials);
            this.v2 = await tds.save(history, credentials);
            this.records = new Map();
            this.load = async (content, password = "test") => {
                const ds = new TextDatasource(
                    Credentials.fromDatasource({ type: "text" }, password)
                );
                ds.setContent(content);
                return ds.load(Credentials.fromPassword(password));
            };
        });

        it("records the save counter and reports rollbacks", async function () {
            const rollbacks = [];
            setFormatCHooks({
                kdfProfile: TEST_KDF,
                getVaultRecord: (fileId) => this.records.get(fileId) || null,
                setVaultRecord: (fileId, record) => void this.records.set(fileId, record),
                onRollback: (info) => void rollbacks.push(info)
            });
            await this.load(this.v2);
            const fileId = inspect(this.v2).fileId;
            expect(this.records.get(fileId)).to.deep.equal({ seq: 2, kdf: TEST_KDF });
            await this.load(this.v0);
            expect(rollbacks).to.deep.equal([{ fileId, seq: 0, lastSeq: 2 }]);
            // the highest seen counter is kept, so the warning repeats
            expect(this.records.get(fileId).seq).to.equal(2);
        });

        it("lets onRollback abort the open", async function () {
            setFormatCHooks({
                getVaultRecord: () => ({ seq: 9, kdf: TEST_KDF }),
                onRollback: () => {
                    throw new Error("rollback refused");
                }
            });
            let error = null;
            try {
                await this.load(this.v1);
            } catch (err) {
                error = err;
            }
            expect(error.message).to.contain("rollback refused");
        });

        it("refuses KDF parameters above the device ceiling unless confirmed", async function () {
            const smallLimit = { m: 8192 * 2, t: 1, p: 1 };
            setFormatCHooks({ maxKdf: smallLimit });
            setUncheckedArgon(async () => {
                throw new Error("Argon2 must not run before confirmation");
            });
            let error = null;
            try {
                await this.load(this.v0);
            } catch (err) {
                error = err;
            }
            expect(error).to.be.an("error");
            expect(error.message).to.contain("were not accepted");
            setUncheckedArgon(null);
            const asked = [];
            setFormatCHooks({
                maxKdf: smallLimit,
                confirmKdf: (info) => {
                    asked.push(info);
                    return true;
                }
            });
            await this.load(this.v0);
            expect(asked).to.deep.equal([
                { kdf: TEST_KDF, reason: "device-limit", previous: null }
            ]);
        });

        it("accepts a device ceiling above the format bounds", async function () {
            setFormatCHooks({ maxKdf: { m: 4 * 1048576, t: 64, p: 64 } });
            await this.load(this.v0);
        });

        it("asks when parameters increased since the last open", async function () {
            const asked = [];
            setFormatCHooks({
                getVaultRecord: () => ({ seq: 0, kdf: { m: 19456, t: 2, p: 1 } }),
                confirmKdf: (info) => {
                    asked.push(info.reason);
                    return false;
                }
            });
            await this.load(this.v0); // unchanged: no question
            expect(asked).to.deep.equal([]);
            setFormatCHooks({
                getVaultRecord: () => ({ seq: 0, kdf: { m: 19456, t: 1, p: 1 } }),
                confirmKdf: (info) => {
                    asked.push(info.reason);
                    return false;
                }
            });
            let error = null;
            try {
                await this.load(this.v0);
            } catch (err) {
                error = err;
            }
            expect(asked).to.deep.equal(["increased"]);
            expect(error).to.be.an("error");
        });
    });

    it("merges into a format C vault", function () {
        const vault = createSampleVault();
        const history = vault.format.getHistory();
        const merged = VaultFormatC.vaultFromMergedHistories(history, history);
        expect(merged.format.getFormat()).to.equal(VaultFormatC);
        expect(merged.format.getHistory().format).to.equal(VaultFormatID.C);
    });

    it("is not confused by tampered content", async function () {
        const tds = new TextDatasource(Credentials.fromDatasource({ type: "text" }, "test"));
        const content = await tds.save(
            createSampleVault().format.getHistory(),
            Credentials.fromPassword("test")
        );
        const bytes = containerOf(content);
        bytes[bytes.length - 1] ^= 1;
        writeFileSync(this.path, SIGNATURE + Buffer.from(bytes).toString("base64"));
        const fds = new FileDatasource(
            Credentials.fromDatasource({ type: "file", path: this.path }, "test")
        );
        let error = null;
        try {
            await fds.load(Credentials.fromPassword("test"));
        } catch (err) {
            error = err;
        }
        expect(error.code).to.equal("CORRUPT");
    });
});
