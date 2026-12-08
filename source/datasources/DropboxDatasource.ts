import { TextDatasource } from "./TextDatasource.js";
import { fireInstantiationHandlers, registerDatasource } from "./register.js";
import { Credentials } from "../credentials/Credentials.js";
import { getCredentials } from "../credentials/memory/credentials.js";
import { getSharedAppEnv } from "../env/appEnv.js";
import { refreshDropboxToken } from "../tools/dropboxAuth.js";
import {
    DatasourceConfigurationDropbox,
    DatasourceLoadedData,
    EncryptedContent,
    History
} from "../types.js";

/**
 * Datasource for Dropbox archives
 * @augments TextDatasource
 * @memberof module:Buttercup
 */
function isAuthFailure(err: any): boolean {
    const status = err?.status ?? err?._info?.status ?? err?.info?.status;
    if (status === 401) return true;
    return /\b401\b/.test(String(err?.message || ""));
}

export default class DropboxDatasource extends TextDatasource {
    appKey: string;
    client: any;
    path: string;
    refreshToken: string;
    token: string;
    private _refreshing: Promise<void> = null;

    /**
     * Datasource for Dropbox accounts
     * @param credentials Credentials instance to configure the
     *  datsource with
     */
    constructor(credentials: Credentials) {
        super(credentials);
        const { data: credentialData } = getCredentials(credentials.id);
        const { datasource: datasourceConfig } = credentialData as {
            datasource: DatasourceConfigurationDropbox;
        };
        const { token, path, refreshToken = null, appKey = null } = datasourceConfig;
        this.path = path;
        this.token = token;
        this.refreshToken = refreshToken;
        this.appKey = appKey;
        const createClient = getSharedAppEnv().getProperty("net/dropbox/v1/newClient");
        this.client = createClient(token);
        this.type = "dropbox";
        fireInstantiationHandlers("dropbox", this);
    }

    /**
     * Get the datasource configuration
     * @memberof DropboxDatasource
     */
    getConfiguration(): DatasourceConfigurationDropbox {
        return {
            type: "dropbox",
            token: this.token,
            path: this.path,
            ...(this.refreshToken ? { refreshToken: this.refreshToken, appKey: this.appKey } : {})
        };
    }

    /**
     * Whether this connection can renew its own access token (signed in with
     * the app's own Dropbox app key, PKCE and a refresh token)
     */
    get canRefresh(): boolean {
        return !!(this.refreshToken && this.appKey);
    }

    /**
     * Replace the tokens (after a refresh or a new sign-in): updates the
     * stored credentials and emits "updated" so the source record is saved
     */
    updateTokens(accessToken: string, refreshToken?: string, appKey?: string) {
        this.token = accessToken;
        if (refreshToken) this.refreshToken = refreshToken;
        if (appKey) this.appKey = appKey;
        const createClient = getSharedAppEnv().getProperty("net/dropbox/v1/newClient");
        this.client = createClient(accessToken);
        const { data: credentialData } = getCredentials(this.credentials.id);
        credentialData.datasource.token = accessToken;
        if (refreshToken) credentialData.datasource.refreshToken = refreshToken;
        if (appKey) credentialData.datasource.appKey = appKey;
        this.emit("updated");
    }

    private async _refresh(): Promise<void> {
        if (!this._refreshing) {
            this._refreshing = refreshDropboxToken({
                appKey: this.appKey,
                refreshToken: this.refreshToken
            })
                .then(({ accessToken }) => this.updateTokens(accessToken))
                .finally(() => {
                    this._refreshing = null;
                });
        }
        return this._refreshing;
    }

    /** Run a request; on an expired token, refresh once and retry */
    private async _withToken<T>(request: () => Promise<T>): Promise<T> {
        try {
            return await request();
        } catch (err) {
            if (!this.canRefresh || !isAuthFailure(err)) throw err;
            await this._refresh();
            return request();
        }
    }

    /**
     * Load an archive from the datasource
     * @param credentials The credentials for decryption
     * @returns A promise that resolves archive history
     * @memberof DropboxDatasource
     */
    load(credentials: Credentials): Promise<DatasourceLoadedData> {
        if (this.hasContent) {
            return super.load(credentials);
        }
        return this._withToken(() => this.client.getFileContents(this.path)).then((content) => {
            this.setContent(content as string);
            return super.load(credentials);
        });
    }

    /**
     * Save an archive using the datasource
     * @param history The archive history to save
     * @param credentials The credentials to save with
     * @returns A promise that resolves when saving has completed
     * @memberof DropboxDatasource
     */
    save(history: History, credentials: Credentials): Promise<EncryptedContent> {
        return super
            .save(history, credentials)
            .then((encryptedContent: EncryptedContent) =>
                this._withToken(() => this.client.putFileContents(this.path, encryptedContent))
            );
    }

    /**
     * Whether or not the datasource supports bypassing remote fetch operations
     * @returns True if content can be set to bypass fetch operations,
     *  false otherwise
     * @memberof DropboxDatasource
     */
    supportsRemoteBypass(): boolean {
        return true;
    }
}

registerDatasource("dropbox", DropboxDatasource);
