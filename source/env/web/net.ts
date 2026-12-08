import { DropboxClient } from "../../net/dropbox.js";

export function getNetResources() {
    return {
        "net/dropbox/v1/newClient": (token: string) =>
            new DropboxClient(token, {
                compat: true,
                compatCorsHack: false
            })
    };
}
