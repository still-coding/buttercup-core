import { Layerr } from "layerr";

const DELETE_URL = "https://api.dropboxapi.com/2/files/delete_v2";
const DIRECTORY_CONTENTS_URL = "https://api.dropboxapi.com/2/files/list_folder";
const DIRECTORY_CONTENTS_CONTINUE_URL = "https://api.dropboxapi.com/2/files/list_folder/continue";
// Safety stop for a server that keeps answering has_more
const DIRECTORY_MAX_PAGES = 100;
const DIRECTORY_CREATE_URL = "https://api.dropboxapi.com/2/files/create_folder_v2";
const DOWNLOAD_URL = "https://content.dropboxapi.com/2/files/download";
const METADATA_URL = "https://api.dropboxapi.com/2/files/get_metadata";
const UPLOAD_URL = "https://content.dropboxapi.com/2/files/upload";
const CONTENT_TYPE_CORS_HACK = "text/plain; charset=dropbox-cors-hack";
const CONTENT_TYPE_OCTET_STREAM = "application/octet-stream";

export interface DropboxClientConfig {
    compat?: boolean;
    compatCorsHack?: boolean;
    /** @deprecated Use `compatCorsHack` instead */
    compatPutCorsHack?: boolean;
    headers?: Record<string, string>;
}

interface DropboxItemResult {
    ".tag": "file" | "folder";
    "client_modified"?: string;
    "content_hash"?: string;
    "id": string;
    "name": string;
    "path_display": string;
    "size"?: number;
}

export interface DropboxPathInfo {
    name: string;
    path: string;
    hash?: string;
    modified?: Date;
    type: "file" | "directory";
    id: string;
    size: number;
}

interface RequestConfig {
    method: string;
    url: string;
    headers: Record<string, string>;
    query?: Record<string, string>;
    body?: string;
}

function convertDropboxPathInfo(item: DropboxItemResult): DropboxPathInfo {
    const dropboxType = item[".tag"];
    if (/^(file|folder)$/.test(dropboxType) !== true) {
        throw new Error(`Unrecognised item type: ${dropboxType}`);
    }
    const type = dropboxType === "folder" ? "directory" : "file";
    return {
        name: item.name,
        path: item.path_display,
        type,
        id: item.id,
        size: item.size || 0,
        modified: item.client_modified ? new Date(item.client_modified) : undefined,
        hash: item.content_hash ? item.content_hash : undefined
    };
}

function urlSafeJSONStringify(obj: Record<string, any>): string {
    return JSON.stringify(obj).replace(/[\u007f-\uffff]/g, (char) => {
        const encoded = `000${char.charCodeAt(0).toString(16)}`.slice(-4);
        return `\\u${encoded}`;
    });
}

function getCompatQuery(token: string): Record<string, string> {
    return {
        authorization: `Bearer ${token}`,
        reject_cors_preflight: "true"
    };
}

function getJSONHeaders(token: string, config: DropboxClientConfig): Record<string, string> {
    const { compat = false, headers = {} } = config;
    return compat
        ? {
              ...headers,
              "Content-Type":
                  config.compatCorsHack === false ? "application/json" : CONTENT_TYPE_CORS_HACK
          }
        : {
              ...headers,
              "Authorization": `Bearer ${token}`,
              "Content-Type": "application/json"
          };
}

async function request(config: RequestConfig): Promise<any> {
    const url = new URL(config.url);
    if (config.query) {
        const query = Object.entries(config.query)
            .map(([key, value]) => `${encodeURIComponent(key)}=${encodeURIComponent(value)}`)
            .join("&");
        if (query) url.search = query;
    }
    const response = await globalThis.fetch(url.toString(), {
        method: config.method,
        headers: config.headers,
        body: config.body
    });
    if (!response.ok) {
        throw new Layerr(
            {
                // No URL: in compat mode its query carries the access token
                info: {
                    status: response.status,
                    statusText: response.statusText
                }
            },
            `Request failed: ${response.status} ${response.statusText}`
        );
    }
    return response;
}

export class DropboxClient {
    protected _config: DropboxClientConfig;
    private __token: string;

    constructor(token: string, config: DropboxClientConfig = {}) {
        this.__token = token;
        this._config = config;
    }

    async createDirectory(path: string): Promise<void> {
        const { compat = false } = this._config;
        await request({
            method: "POST",
            url: DIRECTORY_CREATE_URL,
            headers: getJSONHeaders(this.__token, this._config),
            query: compat ? getCompatQuery(this.__token) : {},
            body: JSON.stringify({ path, autorename: false })
        });
    }

    async delete(path: string): Promise<void> {
        const { compat = false } = this._config;
        await request({
            method: "POST",
            url: DELETE_URL,
            headers: getJSONHeaders(this.__token, this._config),
            query: compat ? getCompatQuery(this.__token) : {},
            body: JSON.stringify({ path })
        });
    }

    /** @deprecated Use `delete` instead */
    async deleteFile(path: string): Promise<void> {
        await this.delete(path);
    }

    async getDirectoryContents(dirPath: string): Promise<Array<DropboxPathInfo>> {
        const { compat = false } = this._config;
        const path = dirPath === "/" ? "" : dirPath;
        const post = async (url: string, body: Record<string, any>) => {
            const response = await request({
                method: "POST",
                url,
                headers: getJSONHeaders(this.__token, this._config),
                query: compat ? getCompatQuery(this.__token) : {},
                body: JSON.stringify(body)
            });
            return response.json();
        };
        let page = await post(DIRECTORY_CONTENTS_URL, {
            path,
            recursive: false,
            limit: 2000,
            include_media_info: false,
            include_deleted: false,
            include_has_explicit_shared_members: false,
            include_mounted_folders: true
        });
        const entries: Array<DropboxItemResult> = [...page.entries];
        // Dropbox returns at most `limit` entries per call; fetch the rest
        for (let pages = 1; page.has_more && page.cursor; pages += 1) {
            if (pages >= DIRECTORY_MAX_PAGES) {
                throw new Error("Dropbox folder listing did not finish");
            }
            page = await post(DIRECTORY_CONTENTS_CONTINUE_URL, { cursor: page.cursor });
            entries.push(...page.entries);
        }
        return entries.map(convertDropboxPathInfo);
    }

    async getFileContents(filename: string): Promise<string> {
        const { compat = false, headers = {} } = this._config;
        const response = await request({
            method: "GET",
            url: DOWNLOAD_URL,
            headers: compat
                ? { ...headers }
                : {
                      ...headers,
                      "Authorization": `Bearer ${this.__token}`,
                      "Content-Type": "text/plain",
                      "Dropbox-API-Arg": urlSafeJSONStringify({ path: filename })
                  },
            query: compat
                ? {
                      arg: urlSafeJSONStringify({ path: filename }),
                      ...getCompatQuery(this.__token)
                  }
                : {}
        });
        return response.text();
    }

    async getInfo(path: string): Promise<DropboxPathInfo> {
        if (!path || path === "/") {
            throw new Error("Reading metadata of root not supported by Dropbox");
        }
        const { compat = false } = this._config;
        const response = await request({
            method: "POST",
            url: METADATA_URL,
            headers: getJSONHeaders(this.__token, this._config),
            query: compat ? getCompatQuery(this.__token) : {},
            body: JSON.stringify({ path })
        });
        return convertDropboxPathInfo(await response.json());
    }

    async putFileContents(filename: string, data: string): Promise<void> {
        const { compat = false, headers = {} } = this._config;
        await request({
            method: "POST",
            url: UPLOAD_URL,
            query: {
                arg: JSON.stringify({ path: filename, mode: "overwrite" }),
                ...(compat ? getCompatQuery(this.__token) : {})
            },
            headers: compat
                ? {
                      ...headers,
                      "Content-Type":
                          this._config.compatCorsHack === false ||
                          this._config.compatPutCorsHack === false
                              ? CONTENT_TYPE_OCTET_STREAM
                              : CONTENT_TYPE_CORS_HACK
                  }
                : {
                      ...headers,
                      "Authorization": `Bearer ${this.__token}`,
                      "Content-Type": CONTENT_TYPE_OCTET_STREAM
                  },
            body: data
        });
    }
}
