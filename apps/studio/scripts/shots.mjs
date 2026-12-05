import { createReadStream } from 'node:fs';
import { stat } from 'node:fs/promises';
import { createServer } from 'node:http';
import { extname, join, normalize } from 'node:path';
import { chromium } from 'playwright';

const dist = join(process.cwd(), 'dist');
const MIME = { '.html': 'text/html', '.js': 'text/javascript', '.mjs': 'text/javascript', '.css': 'text/css', '.wasm': 'application/wasm', '.json': 'application/json' };
const server = createServer(async (req, res) => {
  const url = new URL(req.url, 'http://x');
  let p = decodeURIComponent(url.pathname);
  if (p.endsWith('/')) p += 'index.html';
  const target = join(dist, normalize(p));
  try {
    await stat(target);
    res.writeHead(200, { 'content-type': MIME[extname(target)] ?? 'application/octet-stream' });
    createReadStream(target).pipe(res);
  } catch {
    res.writeHead(404); res.end('nf');
  }
});
await new Promise((r) => server.listen(4184, '127.0.0.1', r));
const browser = await chromium.launch({ args: ['--no-sandbox'] });
const page = await browser.newPage({ viewport: { width: 1680, height: 1000 } });
await page.goto('http://127.0.0.1:4184/index.html', { waitUntil: 'load' });
await page.waitForFunction(() => document.body.dataset['aegisflow'] === 'ready', null, { timeout: 30000 });
await page.waitForTimeout(1200);

// click a blocked call in the DAG
await page.getByRole('button', { name: 'Provenance' }).click();
await page.waitForTimeout(400);
const blocked = page.locator('svg g rect.stroke-guard-500').first();
if (await blocked.count()) {
  await blocked.click();
  await page.waitForTimeout(400);
}
await page.screenshot({ path: '/tmp/shot-dag.png' });

await page.getByRole('button', { name: 'Sandbox' }).click();
await page.waitForTimeout(400);
await page.screenshot({ path: '/tmp/shot-inspector.png' });

await page.getByRole('button', { name: 'Policy' }).click();
await page.waitForTimeout(400);
await page.screenshot({ path: '/tmp/shot-policy.png' });

await page.getByRole('button', { name: 'Red-Team' }).click();
await page.getByRole('button', { name: /run 20-vector suite/ }).click();
await page.waitForFunction(() => document.body.innerText.includes('naive compromised'), null, { timeout: 30000 });
await page.waitForTimeout(400);
await page.screenshot({ path: '/tmp/shot-redteam.png' });

await browser.close();
server.close();
console.log('screenshots written');
