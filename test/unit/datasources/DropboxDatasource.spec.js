import { expect } from "chai";
import { sha256 } from "@noble/hashes/sha2.js";
import { utf8ToBytes } from "@noble/hashes/utils.js";
import {
    Credentials,
    DropboxDatasource,
    createDropboxAuthRequest,
    dropboxStateMatches,
    exchangeDropboxCode,
    refreshDropboxToken
} from "../../../dist/node/index.js";
import { getCredentials } from "../../../dist/node/credentials/memory/credentials.js";

const base64Url = (bytes) =>
    Buffer.from(bytes)
        .toString("base64")
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/, "");

function fakeFetch(responses) {
    const calls = [];
    const fn = async (url, init) => {
        calls.push({ url, body: Object.fromEntries(new URLSearchParams(init.body)) });
        const { status = 200, json } = responses.shift();
        return { ok: status < 400, status, json: async () => json };
    };
    fn.calls = calls;
    return fn;
}

describe("Dropbox PKCE sign-in (audit 2026-12-08, findings 4 and 10)", function () {
    it("builds an authorisation URL with an S256 challenge and a random state", function () {
        const a = createDropboxAuthRequest({
            appKey: "key",
            redirectUri: "http://127.0.0.1:53682/"
        });
        const b = createDropboxAuthRequest({
            appKey: "key",
            redirectUri: "http://127.0.0.1:53682/"
        });
        const url = new URL(a.url);
        expect(url.origin + url.pathname).to.equal("https://www.dropbox.com/oauth2/authorize");
        const q = url.searchParams;
        expect(q.get("response_type")).to.equal("code");
        expect(q.get("token_access_type")).to.equal("offline");
        expect(q.get("code_challenge_method")).to.equal("S256");
        expect(q.get("code_challenge")).to.equal(base64Url(sha256(utf8ToBytes(a.codeVerifier))));
        expect(q.get("state")).to.equal(a.state);
        expect(a.codeVerifier).to.have.length.within(43, 128);
        expect(a.state).to.not.equal(b.state);
        expect(a.codeVerifier).to.not.equal(b.codeVerifier);
        expect(a.url).to.not.include(a.codeVerifier);
    });

    it("matches the legacy PKCE base64url vector", function () {
        const originalGetRandomValues = globalThis.crypto.getRandomValues;
        globalThis.crypto.getRandomValues = (bytes) => {
            const offset = bytes.length === 32 ? 0 : 32;
            for (let i = 0; i < bytes.length; i += 1) bytes[i] = offset + i;
            return bytes;
        };
        try {
            const request = createDropboxAuthRequest({
                appKey: "key",
                redirectUri: "http://127.0.0.1:53682/"
            });
            expect(request.codeVerifier).to.equal("AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8");
            expect(request.state).to.equal("ICEiIyQlJicoKSorLC0uLw");
            expect(new URL(request.url).searchParams.get("code_challenge")).to.equal(
                "6oZqdX5MOLq_qBJ8vppAnT4fk6AP8UiP9zX8-Rev_9A"
            );
        } finally {
            globalThis.crypto.getRandomValues = originalGetRandomValues;
        }
    });

    it("compares the returned state exactly", function () {
        expect(dropboxStateMatches("abc", "abc")).to.be.true;
        expect(dropboxStateMatches("abc", "abd")).to.be.false;
        expect(dropboxStateMatches("abc", undefined)).to.be.false;
        expect(dropboxStateMatches("", "")).to.be.false;
    });

    it("exchanges the code with the verifier and no secret", async function () {
        const fetch = fakeFetch([
            { json: { access_token: "at", refresh_token: "rt", expires_in: 14400 } }
        ]);
        const tokens = await exchangeDropboxCode(
            { appKey: "key", code: "c0de", codeVerifier: "v", redirectUri: "http://127.0.0.1:1/" },
            fetch
        );
        expect(tokens.accessToken).to.equal("at");
        expect(tokens.refreshToken).to.equal("rt");
        expect(fetch.calls[0].url).to.equal("https://api.dropboxapi.com/oauth2/token");
        expect(fetch.calls[0].body).to.deep.equal({
            grant_type: "authorization_code",
            code: "c0de",
            client_id: "key",
            code_verifier: "v",
            redirect_uri: "http://127.0.0.1:1/"
        });
    });

    it("reports a failed token request by status only", async function () {
        const fetch = fakeFetch([{ status: 400, json: { error: "invalid_grant" } }]);
        const err = await refreshDropboxToken(
            { appKey: "k", refreshToken: "secret-rt" },
            fetch
        ).catch((e) => e);
        expect(err.message).to.equal("Dropbox token request failed: 400");
    });
});

describe("datasources/DropboxDatasource token refresh", function () {
    beforeEach(function () {
        this.originalFetch = globalThis.fetch;
        // the request as the datasource would make it, with its current token
        this.get = (ds) => async () => {
            if (ds.token === "expired") {
                const err = new Error("Request failed: 401 Unauthorized");
                err._info = { status: 401 };
                throw err;
            }
            return `content for ${ds.token}`;
        };
    });

    afterEach(function () {
        globalThis.fetch = this.originalFetch;
    });

    it("refreshes an expired token once, stores it and emits updated", async function () {
        globalThis.fetch = fakeFetch([{ json: { access_token: "fresh", expires_in: 14400 } }]);
        const ds = new DropboxDatasource(
            Credentials.fromDatasource(
                {
                    type: "dropbox",
                    token: "expired",
                    path: "/v.bcup",
                    refreshToken: "rt",
                    appKey: "k"
                },
                "test"
            )
        );
        let updated = 0;
        ds.on("updated", () => (updated += 1));
        const content = await ds._withToken(this.get(ds));
        expect(content).to.equal("content for fresh");
        expect(updated).to.equal(1);
        expect(getCredentials(ds.credentials.id).data.datasource.token).to.equal("fresh");
        expect(globalThis.fetch.calls).to.have.lengthOf(1);
        expect(globalThis.fetch.calls[0].body).to.deep.equal({
            grant_type: "refresh_token",
            refresh_token: "rt",
            client_id: "k"
        });
        expect(ds.getConfiguration()).to.include({ refreshToken: "rt", appKey: "k" });
    });

    it("does not try to refresh a legacy token", async function () {
        globalThis.fetch = fakeFetch([]);
        const ds = new DropboxDatasource(
            Credentials.fromDatasource(
                { type: "dropbox", token: "expired", path: "/v.bcup" },
                "test"
            )
        );
        const err = await ds._withToken(this.get(ds)).catch((e) => e);
        expect(err.message).to.include("401");
        expect(globalThis.fetch.calls).to.have.lengthOf(0);
        expect(ds.getConfiguration()).to.not.have.property("refreshToken");
    });
});
