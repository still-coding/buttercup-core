# ButtercuPQ core

**The vault library behind [ButtercuPQ](https://github.com/still-coding/buttercupq-desktop): a post-quantum hardened, actively maintained fork of [Buttercup core](https://github.com/buttercup/buttercup-core).**

[![npm version](https://img.shields.io/npm/v/@still-coding/buttercupq.svg)](https://www.npmjs.com/package/@still-coding/buttercupq) ![node min version](https://img.shields.io/badge/node-%3E%3D%2020.19-lightgrey.svg) ![Tests status](https://github.com/still-coding/buttercupq-core/actions/workflows/test.yml/badge.svg)

## In honour of Buttercup

Buttercup was created by [Perry Mitchell](https://github.com/perry-mitchell) and [Sallar Kaboli](https://github.com/sallar), with many contributors, and for years it was a free, open and well-designed password manager. The original project [has ended](https://gist.github.com/perry-mitchell/43ebfcec4d874b77a704be1d4f2262e6) and its repositories are archived. ButtercuPQ continues that work: the vault model, the formats and most of this code are theirs, and the name is a nod to where it came from.

ButtercuPQ is an independent fork. It is not affiliated with or endorsed by the original Buttercup authors, so please don't send them issues about it; open them [here](https://github.com/still-coding/buttercupq-core/issues) instead.

## What this fork adds

* **Vault format C**: an [iocane/3](https://github.com/still-coding/iocane/blob/master/spec/FORMAT-v3.md) container with Argon2id password slots, hybrid post-quantum recipient slots (X-Wing: X25519 + ML-KEM-768), XChaCha20-Poly1305, and signed links between key versions so a rekey can be told apart from a forged file.
* **Security audits and fixes**: credentials are dropped from memory when a vault locks, Dropbox tokens stay out of URLs and errors, untrusted input is bounded, and the dependency tree has no deprecated or known-vulnerable packages.
* **A smaller surface**: only local files, Dropbox and in-memory datasources remain. Google Drive, WebDAV, the browser-only datasources and unused helpers are gone.
* **Maintained**: current Node.js (20.19 and later), current dependencies, and releases published with npm provenance from GitHub Actions.

## Compatibility with Buttercup

* Opens and saves original Buttercup vaults (formats A and B, `.bcup` files) unchanged. Format B stays the default for new vaults; apps upgrade a vault to format C on request.
* Format C vaults can only be opened by ButtercuPQ apps and this library.
* Internal identifiers keep their Buttercup names on purpose (format signatures such as `b~>buttercup/c`, `bcup_` storage prefixes, the `.bcup` extension), so existing data keeps working.

## Installation

```shell
npm install buttercup@npm:@still-coding/buttercupq
```

Installing under the `buttercup` alias keeps the usual imports working:

```typescript
import { Vault } from "buttercup";       // Node.js
import { Vault } from "buttercup/web";   // browsers / bundlers
```

The library is ESM: import it from an ESM project or through a bundler such as webpack.

## About

The library is built around a **Vault** and its secret **Entry** items (a login, a credit card and so on), organised into **Group** containers. **VaultManager** and **VaultSource** handle several vaults in an application: unlocking, locking, saving, and storing their settings. **Datasources** load and save vaults (local files, Dropbox, memory), and **facades** turn vaults into plain JSON objects for user interfaces.

Features:

* Mergeable vault contents, with history for going back to earlier values
* Encrypted file attachments
* Formats A and B (AES-256, PBKDF2) and format C (Argon2id, XChaCha20-Poly1305, post-quantum recipients)
* Node.js and browser builds

See the [changelog](CHANGELOG.md).

## Usage

Buttercup uses `Vault`s, `Group`s and `Entry`s to manipulate data in a _workspace_-like environment. These 3 constructs have no knowledge of encryption or storage, and simply provide interfaces for working with the data structures.

To manage vaults, their storage and their states in a higher-level manner more appropriate for building applications, check out the `VaultManager` and `VaultSource` constructs.

To get started, we should create a new Vault:

```javascript
import { Vault, init } from "buttercup";

// Initialise environment
init();

// Create an empty vault
const vault1 = new Vault();

// Create aa vault with "General" and "Trash" groups
const vault2 = Vault.createWithDefaults();
```

The `init()` function call is used to initialise the environment (performs the same function as `@buttercup/app-env` used to). It is required for Buttercup to work. It can be called more than once without effect.

Entries can't be added directly to a Vault, but can be to Groups. Creating Groups and Entries is trivial:

```javascript
const vault = Vault.createWithDefaults();
const myGroup = vault.createGroup("My Group");
const myEntry = myGroup.createEntry("My Entry");
```

Every command on Vaults, Groups and Entries **modifies the Vault instance**, but does not save it to storage. There is no command or need to commit any data - each instance links back to the original Vault. Vaults are saved and loaded using Datasources:

```javascript
import { Credentials, FileDatasource, Vault, init } from "buttercup";

init();

const datasourceCredentials = Credentials.fromDatasource({
    path: "./user.bcup"
}, "masterPassword!");
const fileDatasource = new FileDatasource(datasourceCredentials);
const vault = Vault.createWithDefaults();
vault
    .createGroup("Websites")
        .createEntry("My bank")
            .setProperty("username", "user-name")
            .setProperty("password", "s3cureP4$$");

const vaultCredentials = Credentials.fromPassword("masterPassword!");
await fileDatasource.save(vault.format.history, vaultCredentials);
```

Later:

```javascript
const datasourceCredentials = Credentials.fromDatasource({
    path: "./user.bcup"
}, "masterPassword!");
const fileDatasource = new FileDatasource(datasourceCredentials);

fileDatasource
    .load(datasourceCredentials)
    .then(Vault.createFromHistory)
    .then(vault => {
        // ...
    });
```

Using just a datasource is not recommended as saving and loading is quite low-level and cumbersome. See the [ButtercuPQ desktop app](https://github.com/still-coding/buttercupq-desktop) for an example of how to use the `VaultManager` and other helpful classes.

### Development

To develop ButtercuPQ core, clone the repository and use Node.js 20.19 or later. Install all dependencies by running `npm install` in the project directory. Run the tests to ensure everything is functioning correctly: `npm test`.

## Vault Formats

Three [vault formats](VAULT_FORMAT.md) are supported. **Format A** (legacy) and **Format B** are the original Buttercup formats; **Format C** is this fork's iocane/3 container. Format B is the default for new vaults:

```javascript
import { VaultFormatB, init, setDefaultFormat } from "buttercup";

init();

setDefaultFormat(VaultFormatB);
```

Apps move a vault to format C with the format C upgrade (`VaultFormatC`), which is one way: older Buttercup apps cannot read the result.

## Supported environments

* Node.js 20.19 and later
* Current Chromium- and Firefox-based browsers (WebCrypto required)
* React Native, as used by the [ButtercuPQ mobile app](https://github.com/still-coding/buttercupq-mobile)

## Licence

MIT, unchanged from the original: copyright (c) 2015 Perry Mitchell, with fork changes by still-coding. See [LICENSE](LICENSE).
