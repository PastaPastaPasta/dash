// Screenshots of every page at desktop and phone widths, light and dark, at 2x.
//   node e2e/shots.mjs <base url> <out dir> <pages.json>
// pages.json: [{"name": "home", "path": "/"}, ...]
import { createRequire } from "node:module";
import { readFileSync, mkdirSync } from "node:fs";
import { execSync } from "node:child_process";

const require = createRequire(import.meta.url);
// playwright-core is not a dependency of this repository: name it with PLAYWRIGHT_CORE, or have it installed globally
let playwright;
const root = execSync("npm root -g").toString().trim();
for (const name of [process.env.PLAYWRIGHT_CORE, "playwright-core", `${root}/playwright-core`, `${root}/playwright`,
                    `${root}/@playwright/mcp/node_modules/playwright-core`]) {
  if (!name) continue;
  try { playwright = require(name); break; } catch {}
}
if (!playwright) throw new Error("playwright-core not found: set PLAYWRIGHT_CORE to its directory");
const [base, out, list] = process.argv.slice(2);
const pages = JSON.parse(readFileSync(list, "utf8"));
mkdirSync(out, { recursive: true });
const sizes = { desktop: { width: 1440, height: 900 }, phone: { width: 390, height: 844 } };
const only = process.env.SHOTS_ONLY ? process.env.SHOTS_ONLY.split(",") : null;
const browser = await playwright.chromium.launch({ channel: process.env.SHOTS_CHANNEL || "chrome" });
let overflow = 0;
for (const scheme of ["light", "dark"]) {
  for (const [size, viewport] of Object.entries(sizes)) {
    const context = await browser.newContext({ viewport, deviceScaleFactor: 2, colorScheme: scheme });
    const page = await context.newPage();
    for (const entry of pages) {
      if (only && !only.includes(entry.name)) continue;
      if (entry.schemes && !entry.schemes.includes(scheme)) continue;
      try {
        await page.goto(base + entry.path, { waitUntil: "load" });
      } catch (error) {  // a loaded machine: once more
        console.log(`retry ${entry.name}: ${error.message.split("\n")[0]}`);
        await page.goto(base + entry.path, { waitUntil: "load", timeout: 120000 });
      }
      const wide = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
      if (wide > 0) { overflow++; console.log(`OVERFLOW ${wide}px ${size} ${entry.name}`); }
      await page.screenshot({ path: `${out}/${entry.name}-${size}-${scheme}.png`, fullPage: true });
    }
    await context.close();
  }
}
await browser.close();
console.log(overflow ? `${overflow} pages overflow horizontally` : "no horizontal overflow");
process.exit(overflow ? 1 : 0);
