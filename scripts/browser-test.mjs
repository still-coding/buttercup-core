// Runs the browser specs in headless browsers with mocha (replaces karma,
// which is unmaintained). Bundles source/index.web.ts, test/web/index.js and
// the specs with webpack (the library's own config, with the changes karma
// used), serves them on 127.0.0.1 with mocha and sinon, and reports results
// here. Exit code 1 on any failure or if nothing ran.
//
//   node scripts/browser-test.mjs                    # Chrome
//   BROWSERS=chrome,firefox node scripts/browser-test.mjs
//   CHROME_BIN=/usr/bin/chromium FIREFOX_BIN=/usr/bin/firefox ...   (installed browsers)
import { createServer } from "node:http";
import { readFile } from "node:fs/promises";
import { readdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";
import { mkdirSync, writeFileSync } from "node:fs";
import puppeteer from "puppeteer";

const require = createRequire(import.meta.url);
const webpack = require("webpack");

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

/** Spec files under a folder, as served paths, sorted */
function specs(dir) {
    return readdirSync(path.join(ROOT, dir), { recursive: true })
        .filter((f) => f.endsWith(".spec.js"))
        .map((f) => `${dir}/${f.split(path.sep).join("/")}`)
        .sort();
}
const OUT = ".browser-test";
const SCRIPTS = [
    "node_modules/mocha/mocha.js",
    "node_modules/chai/chai.js",
    "node_modules/sinon/pkg/sinon.js",
    `${OUT}/tests.js`
];

/** One test bundle: the library entry, the test setup, then every spec */
function bundle() {
    const outDir = path.join(ROOT, OUT);
    mkdirSync(outDir, { recursive: true });
    const imports = ["source/index.web.ts", "test/web/index.js", ...specs("test/web")];
    const entry = path.join(outDir, "entry.js");
    writeFileSync(entry, imports.map((f) => `import "../${f}";`).join("\n") + "\n");
    const config = require(path.join(ROOT, "webpack.config.cjs"));
    // A plain script for the test page, not the published ES module
    delete config.experiments;
    delete config.externalsType;
    config.entry = entry;
    config.output = { path: outDir, filename: "tests.js" };
    config.mode = process.env.BUNDLE === "production" ? "production" : "development";
    config.devtool = "inline-source-map";
    config.module.rules.push({ test: /\.(png|jpg)$/, use: "arraybuffer-loader" });
    config.module.rules.unshift({
        test: /\.js$/,
        exclude: /node_modules/,
        use: {
            loader: "babel-loader",
            options: {
                presets: [["@babel/preset-env", { useBuiltIns: false, targets: { firefox: "70" } }]]
            }
        }
    });
    const tsRule = config.module.rules.find(
        (rule) => rule.test && /\.ts/.test(rule.test.toString())
    );
    tsRule.use.options.configFile = tsRule.use.options.configFile.replace(
        "tsconfig.web.json",
        "tsconfig.web.test.json"
    );
    return new Promise((resolve, reject) => {
        webpack(config, (err, stats) => {
            if (err) return reject(err);
            if (stats.hasErrors())
                return reject(new Error(stats.toString({ all: false, errors: true })));
            resolve();
        });
    });
}
const MOCHA_TIMEOUT = 10000;
const RUN_TIMEOUT = 5 * 60 * 1000;
const BROWSERS = (process.env.BROWSERS || "chrome")
    .split(",")
    .map((b) => b.trim())
    .filter(Boolean);

const TYPES = {
    ".js": "text/javascript",
    ".html": "text/html",
    ".wasm": "application/wasm",
    ".map": "application/json"
};

function page() {
    const tags = SCRIPTS.map((s) => `<script src="/${s}"></script>`);
    // The spec files run after setup; mocha starts once they are all loaded
    tags.splice(
        3,
        0,
        `<script>mocha.setup({ ui: "bdd", timeout: ${MOCHA_TIMEOUT} }); window.expect = chai.expect;</script>`
    );
    return `<!DOCTYPE html><html><head><meta charset="utf-8"></head><body><div id="mocha"></div>
${tags.join("\n")}
<script>
const results = { passes: 0, failures: 0, failed: [] };
const runner = mocha.run();
runner.on("pass", (t) => { results.passes++; console.log("__bt pass " + t.fullTitle()); });
runner.on("fail", (t, err) => {
    results.failures++;
    results.failed.push({ title: t.fullTitle(), error: String((err && (err.stack || err.message)) || err) });
    console.log("__bt fail " + t.fullTitle());
});
runner.on("end", () => { window.__btResults = results; });
</script></body></html>`;
}

function serve() {
    const html = page();
    const server = createServer(async (req, res) => {
        // Only this server's own address: a page in another browser tab must
        // not reach it through DNS rebinding (security review 2026-12-11)
        if (req.headers.host !== `127.0.0.1:${server.address().port}`) {
            res.writeHead(403).end();
            return;
        }
        const url = new URL(req.url, "http://localhost");
        if (url.pathname === "/") {
            res.writeHead(200, { "Content-Type": "text/html" }).end(html);
            return;
        }
        const file = path.resolve(ROOT, "." + decodeURIComponent(url.pathname));
        if (!file.startsWith(ROOT + path.sep)) {
            res.writeHead(403).end();
            return;
        }
        try {
            const body = await readFile(file);
            res.writeHead(200, {
                "Content-Type": TYPES[path.extname(file)] || "application/octet-stream"
            }).end(body);
        } catch {
            res.writeHead(404).end();
        }
    });
    return new Promise((resolve) => server.listen(0, "127.0.0.1", () => resolve(server)));
}

async function runIn(browserName, url) {
    // CHROME_BIN / FIREFOX_BIN pick an installed browser (as with karma);
    // otherwise Puppeteer's own download is used
    const executablePath = process.env[`${browserName.toUpperCase()}_BIN`] || undefined;
    const browser = await puppeteer.launch({
        browser: browserName,
        headless: true,
        executablePath
    });
    const errors = [];
    try {
        const tab = await browser.newPage();
        tab.on("console", (msg) => {
            const text = msg.text();
            if (text.startsWith("__bt pass ")) console.log(`  ✔ ${text.slice(10)}`);
            else if (text.startsWith("__bt fail ")) console.log(`  ✘ ${text.slice(10)}`);
        });
        tab.on("pageerror", (err) => errors.push(String(err && err.message ? err.message : err)));
        await tab.goto(url);
        await tab.waitForFunction("window.__btResults", { timeout: RUN_TIMEOUT, polling: 250 });
        const results = await tab.evaluate(() => window.__btResults);
        return { ...results, errors };
    } finally {
        await browser.close();
    }
}

await bundle();
const server = await serve();
const url = `http://127.0.0.1:${server.address().port}/`;
let ok = true;
try {
    for (const name of BROWSERS) {
        console.log(`\n${name}:`);
        const { passes, failures, failed, errors } = await runIn(name, url);
        for (const f of failed)
            console.log(`\n  ✘ ${f.title}\n${f.error.replace(/^/gm, "      ")}`);
        for (const e of errors) console.log(`\n  page error: ${e}`);
        console.log(`\n  ${name}: ${passes} passing, ${failures} failing`);
        if (failures > 0 || passes === 0 || errors.length > 0) ok = false;
    }
} finally {
    server.close();
}
process.exit(ok ? 0 : 1);
