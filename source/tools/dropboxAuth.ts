import { sha256 } from "@noble/hashes/sha2.js";
import { utf8ToBytes } from "@noble/hashes/utils.js";

// Dropbox OAuth2 with PKCE (no client secret) and refresh tokens, for an app
// key registered by the application. Replaces the implicit grant through the
// closed upstream project's redirect (audit 2026-12-08, findings 4 and 10).

const AUTHORIZE_URL = "https://www.dropbox.com/oauth2/authorize";
const TOKEN_URL = "https://api.dropboxapi.com/oauth2/token";

type FetchFunction = (url: string, init?: any) => Promise<any>;

export interface DropboxAuthRequest {
    /** Open this in the system browser */
    url: string;
    /** Must come back unchanged with the redirect: compare before using the code */
    state: string;
    /** Keep in memory until the code is exchanged; never send it anywhere else */
    codeVerifier: string;
}

export interface DropboxTokens {
    accessToken: string;
    /** Only from the code exchange (token_access_type=offline) */
    refreshToken?: string;
    /** Milliseconds since the epoch */
    expiresAt: number;
}

function base64Url(bytes: Uint8Array | number[]): string {
    let binary = "";
    for (const byte of bytes) binary += String.fromCharCode(byte);
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function randomToken(length = 32): string {
    return base64Url(globalThis.crypto.getRandomValues(new Uint8Array(length)));
}

function getFetch(fetchImpl?: FetchFunction): FetchFunction {
    const impl = fetchImpl || (globalThis.fetch as FetchFunction);
    if (typeof impl !== "function") throw new Error("No fetch implementation available");
    return impl;
}

/**
 * Start a Dropbox sign-in: an authorisation URL with a PKCE challenge
 * (S256) and a random state, asking for a refresh token
 */
export function createDropboxAuthRequest(options: {
    appKey: string;
    redirectUri: string;
}): DropboxAuthRequest {
    const { appKey, redirectUri } = options;
    if (!appKey || !redirectUri) throw new Error("Dropbox app key and redirect URI are required");
    const codeVerifier = randomToken(32);
    const challenge = base64Url(sha256(utf8ToBytes(codeVerifier)));
    const state = randomToken(16);
    const query = new URLSearchParams({
        client_id: appKey,
        response_type: "code",
        code_challenge: challenge,
        code_challenge_method: "S256",
        token_access_type: "offline",
        redirect_uri: redirectUri,
        state
    });
    return { url: `${AUTHORIZE_URL}?${query.toString()}`, state, codeVerifier };
}

/** Compare a returned state with the expected one (no early exit) */
export function dropboxStateMatches(expected: string, received: unknown): boolean {
    if (typeof expected !== "string" || typeof received !== "string") return false;
    if (expected.length === 0 || expected.length !== received.length) return false;
    let diff = 0;
    for (let i = 0; i < expected.length; i += 1) {
        diff |= expected.charCodeAt(i) ^ received.charCodeAt(i);
    }
    return diff === 0;
}

async function tokenRequest(
    body: Record<string, string>,
    fetchImpl?: FetchFunction
): Promise<DropboxTokens> {
    const response = await getFetch(fetchImpl)(TOKEN_URL, {
        method: "POST",
        headers: { "Content-Type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams(body).toString()
    });
    if (!response.ok) {
        // The body may echo request details: keep only the status
        throw new Error(`Dropbox token request failed: ${response.status}`);
    }
    const json = await response.json();
    if (typeof json?.access_token !== "string" || json.access_token.length === 0) {
        throw new Error("Dropbox token response has no access token");
    }
    const expiresIn = Number.isFinite(json.expires_in) ? json.expires_in : 4 * 60 * 60;
    return {
        accessToken: json.access_token,
        ...(typeof json.refresh_token === "string" ? { refreshToken: json.refresh_token } : {}),
        expiresAt: Date.now() + expiresIn * 1000
    };
}

/** Exchange the authorisation code (after checking the state) for tokens */
export function exchangeDropboxCode(
    options: { appKey: string; code: string; codeVerifier: string; redirectUri: string },
    fetchImpl?: FetchFunction
): Promise<DropboxTokens> {
    const { appKey, code, codeVerifier, redirectUri } = options;
    if (!code || !codeVerifier) throw new Error("Missing authorisation code or verifier");
    return tokenRequest(
        {
            grant_type: "authorization_code",
            code,
            client_id: appKey,
            code_verifier: codeVerifier,
            redirect_uri: redirectUri
        },
        fetchImpl
    );
}

/** Get a new short-lived access token with the refresh token */
export function refreshDropboxToken(
    options: { appKey: string; refreshToken: string },
    fetchImpl?: FetchFunction
): Promise<DropboxTokens> {
    const { appKey, refreshToken } = options;
    return tokenRequest(
        { grant_type: "refresh_token", refresh_token: refreshToken, client_id: appKey },
        fetchImpl
    );
}
