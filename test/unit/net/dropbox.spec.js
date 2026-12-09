import { expect } from "chai";
import { DropboxClient } from "../../../dist/node/index.js";

function mockFetch({ status = 200, statusText = "OK", json = {}, text = "" } = {}) {
    const calls = [];
    globalThis.fetch = async (url, init) => {
        calls.push({ url, init });
        return {
            ok: status >= 200 && status < 300,
            status,
            statusText,
            url,
            json: async () => json,
            text: async () => text
        };
    };
    return calls;
}

describe("net/DropboxClient", function () {
    beforeEach(function () {
        this.originalFetch = globalThis.fetch;
    });

    afterEach(function () {
        globalThis.fetch = this.originalFetch;
    });

    it("downloads file contents with an escaped Dropbox API argument", async function () {
        const calls = mockFetch({ text: "encrypted vault" });
        const client = new DropboxClient("token", { headers: { "X-Test": "custom" } });
        const result = await client.getFileContents("/vaults/pässwörd-🔐.bcup");
        expect(result).to.equal("encrypted vault");
        expect(calls).to.have.lengthOf(1);
        expect(calls[0].url).to.equal("https://content.dropboxapi.com/2/files/download");
        expect(calls[0].init.method).to.equal("GET");
        expect(calls[0].init.headers).to.deep.equal({
            "X-Test": "custom",
            "Authorization": "Bearer token",
            "Content-Type": "text/plain",
            "Dropbox-API-Arg": '{"path":"/vaults/p\\u00e4ssw\\u00f6rd-\\ud83d\\udd10.bcup"}'
        });
        expect(calls[0].init.body).to.equal(undefined);
    });

    it("uploads file contents with the overwrite argument in the query", async function () {
        const calls = mockFetch();
        const client = new DropboxClient("token");
        const result = await client.putFileContents("/vault.bcup", "encrypted vault");
        expect(result).to.equal(undefined);
        expect(calls[0].url).to.equal(
            "https://content.dropboxapi.com/2/files/upload?arg=%7B%22path%22%3A%22%2Fvault.bcup%22%2C%22mode%22%3A%22overwrite%22%7D"
        );
        expect(calls[0].init.method).to.equal("POST");
        expect(calls[0].init.headers).to.deep.equal({
            "Authorization": "Bearer token",
            "Content-Type": "application/octet-stream"
        });
        expect(calls[0].init.body).to.equal("encrypted vault");
    });

    it("lists and converts directory entries", async function () {
        const calls = mockFetch({
            json: {
                entries: [
                    {
                        ".tag": "file",
                        "name": "vault.bcup",
                        "path_display": "/Documents/vault.bcup",
                        "id": "id:file",
                        "size": 123,
                        "client_modified": "2026-12-09T01:02:03Z",
                        "content_hash": "abc123"
                    },
                    {
                        ".tag": "folder",
                        "name": "Archive",
                        "path_display": "/Documents/Archive",
                        "id": "id:folder"
                    }
                ]
            }
        });
        const client = new DropboxClient("token");
        const result = await client.getDirectoryContents("/");
        expect(calls[0].url).to.equal("https://api.dropboxapi.com/2/files/list_folder");
        expect(calls[0].init.method).to.equal("POST");
        expect(calls[0].init.headers).to.deep.equal({
            "Authorization": "Bearer token",
            "Content-Type": "application/json"
        });
        expect(JSON.parse(calls[0].init.body)).to.deep.equal({
            path: "",
            recursive: false,
            limit: 2000,
            include_media_info: false,
            include_deleted: false,
            include_has_explicit_shared_members: false,
            include_mounted_folders: true
        });
        expect(result).to.deep.equal([
            {
                name: "vault.bcup",
                path: "/Documents/vault.bcup",
                type: "file",
                id: "id:file",
                size: 123,
                modified: new Date("2026-12-09T01:02:03Z"),
                hash: "abc123"
            },
            {
                name: "Archive",
                path: "/Documents/Archive",
                type: "directory",
                id: "id:folder",
                size: 0,
                modified: undefined,
                hash: undefined
            }
        ]);
    });

    it("deletes files", async function () {
        const calls = mockFetch();
        const client = new DropboxClient("token");
        const result = await client.deleteFile("/vault.bcup");
        expect(result).to.equal(undefined);
        expect(calls[0].url).to.equal("https://api.dropboxapi.com/2/files/delete_v2");
        expect(calls[0].init.method).to.equal("POST");
        expect(calls[0].init.headers).to.deep.equal({
            "Authorization": "Bearer token",
            "Content-Type": "application/json"
        });
        expect(calls[0].init.body).to.equal('{"path":"/vault.bcup"}');
    });

    it("creates directories without auto-renaming", async function () {
        const calls = mockFetch();
        const client = new DropboxClient("token");
        const result = await client.createDirectory("/Documents/Archive");
        expect(result).to.equal(undefined);
        expect(calls[0].url).to.equal("https://api.dropboxapi.com/2/files/create_folder_v2");
        expect(calls[0].init.method).to.equal("POST");
        expect(calls[0].init.headers).to.deep.equal({
            "Authorization": "Bearer token",
            "Content-Type": "application/json"
        });
        expect(calls[0].init.body).to.equal('{"path":"/Documents/Archive","autorename":false}');
    });

    it("gets converted metadata", async function () {
        const calls = mockFetch({
            json: {
                ".tag": "file",
                "name": "vault.bcup",
                "path_display": "/vault.bcup",
                "id": "id:file",
                "size": 42
            }
        });
        const client = new DropboxClient("token");
        const result = await client.getInfo("/vault.bcup");
        expect(calls[0].url).to.equal("https://api.dropboxapi.com/2/files/get_metadata");
        expect(calls[0].init.method).to.equal("POST");
        expect(calls[0].init.headers.Authorization).to.equal("Bearer token");
        expect(calls[0].init.body).to.equal('{"path":"/vault.bcup"}');
        expect(result).to.deep.equal({
            name: "vault.bcup",
            path: "/vault.bcup",
            type: "file",
            id: "id:file",
            size: 42,
            modified: undefined,
            hash: undefined
        });
    });

    it("follows has_more cursors for large folders", async function () {
        const calls = [];
        const item = (n) => ({
            ".tag": "file",
            "id": `id:${n}`,
            "name": `${n}.bcup`,
            "path_display": `/${n}.bcup`
        });
        const pages = [
            { entries: [item(1), item(2)], has_more: true, cursor: "c1" },
            { entries: [item(3)], has_more: true, cursor: "c2" },
            { entries: [item(4)], has_more: false, cursor: "c3" }
        ];
        globalThis.fetch = async (url, init) => {
            calls.push({ url, init });
            const json = pages[calls.length - 1];
            return { ok: true, status: 200, statusText: "OK", url, json: async () => json };
        };
        const client = new DropboxClient("token");
        const result = await client.getDirectoryContents("/");
        expect(result.map((r) => r.name)).to.deep.equal(["1.bcup", "2.bcup", "3.bcup", "4.bcup"]);
        expect(calls.map((c) => c.url)).to.deep.equal([
            "https://api.dropboxapi.com/2/files/list_folder",
            "https://api.dropboxapi.com/2/files/list_folder/continue",
            "https://api.dropboxapi.com/2/files/list_folder/continue"
        ]);
        expect(JSON.parse(calls[2].init.body)).to.deep.equal({ cursor: "c2" });
    });

    it("keeps the request URL (and a compat-mode token) out of errors", async function () {
        mockFetch({ status: 401, statusText: "Unauthorized" });
        const client = new DropboxClient("secret-token", { compat: true });
        const err = await client.getFileContents("/vault.bcup").catch((e) => e);
        expect(err).to.be.an("error");
        expect(
            JSON.stringify({ message: err.message, info: err._info ?? null, stack: err.stack })
        ).to.not.include("secret-token");
    });

    it("uses compatibility query parameters for downloads", async function () {
        const calls = mockFetch({ text: "contents" });
        const client = new DropboxClient("token", {
            compat: true,
            headers: { "X-Test": "custom" }
        });
        const result = await client.getFileContents("/päss.bcup");
        expect(result).to.equal("contents");
        expect(calls[0].url).to.equal(
            "https://content.dropboxapi.com/2/files/download?arg=%7B%22path%22%3A%22%2Fp%5Cu00e4ss.bcup%22%7D&authorization=Bearer%20token&reject_cors_preflight=true"
        );
        expect(calls[0].init.method).to.equal("GET");
        expect(calls[0].init.headers).to.deep.equal({ "X-Test": "custom" });
    });

    it("uses compatibility query parameters and upload headers", async function () {
        const calls = mockFetch();
        const client = new DropboxClient("token", {
            compat: true,
            compatCorsHack: false,
            headers: { "X-Test": "custom" }
        });
        await client.putFileContents("/vault.bcup", "contents");
        expect(calls[0].url).to.equal(
            "https://content.dropboxapi.com/2/files/upload?arg=%7B%22path%22%3A%22%2Fvault.bcup%22%2C%22mode%22%3A%22overwrite%22%7D&authorization=Bearer%20token&reject_cors_preflight=true"
        );
        expect(calls[0].init.method).to.equal("POST");
        expect(calls[0].init.headers).to.deep.equal({
            "X-Test": "custom",
            "Content-Type": "application/octet-stream"
        });
        expect(calls[0].init.body).to.equal("contents");
    });

    it("throws a status-bearing error for non-2xx responses", async function () {
        mockFetch({ status: 401, statusText: "Unauthorized" });
        const client = new DropboxClient("expired");
        const error = await client.getFileContents("/vault.bcup").catch((err) => err);
        expect(error).to.be.an.instanceOf(Error);
        expect(error.message).to.equal("Request failed: 401 Unauthorized");
        expect(error._info).to.deep.include({ status: 401, statusText: "Unauthorized" });
    });
});
