#!/usr/bin/env node
/**
 * Deployment gate verification.
 *
 * Serves the production build over plain HTTP, opens it in headless Chromium
 * and asserts that the app boots, that SQLite runs, that the naive agent
 * leaks and that the firewall blocks - all without a single API key.
 */
import { createReadStream } from 'node:fs';
import { stat } from 'node:fs/promises';
import { createServer } from 'node:http';
import { extname, join, normalize, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import { chromium } from 'playwright';

const here = fileURLToPath(new URL('.', import.meta.url));
const repoRoot = resolve(here, '../../..');
const dist = join(repoRoot, 'apps', 'studio', 'dist');
const port = Number(process.env['AEGIS_PORT'] ?? 4178);

const MIME = {
  '.html': 'text/html; charset=utf-8',
  '.js': 'text/javascript; charset=utf-8',
  '.mjs': 'text/javascript; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.wasm': 'application/wasm',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.woff2': 'font/woff2',
};

function serve() {
  const server = createServer(async (request, response) => {
    const url = new URL(request.url ?? '/', 'http://localhost');
    let path = decodeURIComponent(url.pathname);
    if (path.endsWith('/')) path += 'index.html';
    const target = join(dist, normalize(path).replace(/^([.][.][/\\])+/, ''));
    try {
      const info = await stat(target);
      if (!info.isFile()) throw new Error('not a file');
      response.writeHead(200, { 'content-type': MIME[extname(target)] ?? 'application/octet-stream' });
      createReadStream(target).pipe(response);
    } catch {
      response.writeHead(404, { 'content-type': 'text/plain' });
      response.end('not found');
    }
  });
  return new Promise((resolveServer) => server.listen(port, '127.0.0.1', () => resolveServer(server)));
}

async function main() {
  await stat(join(dist, 'index.html'));
  const server = await serve();
  const browser = await chromium.launch({ args: ['--no-sandbox', '--disable-dev-shm-usage'] });
  const context = await browser.newContext();
  const page = await context.newPage();

  const consoleErrors = [];
  const pageErrors = [];
  const failedRequests = [];
  page.on('console', (message) => {
    if (message.type() === 'error') consoleErrors.push(message.text());
  });
  page.on('pageerror', (error) => pageErrors.push(String(error)));
  page.on('requestfailed', (request) => failedRequests.push(request.url() + ' ' + (request.failure()?.errorText ?? '')));

  const started = Date.now();
  await page.goto('http://127.0.0.1:' + port + '/index.html', { waitUntil: 'load' });
  await page.waitForFunction(() => document.body.dataset['aegisflow'] === 'ready', null, { timeout: 30000 });
  const interactiveMs = Date.now() - started;

  const report = await page.evaluate(() => window.__aegisflow ?? null);

  console.log('--- deployment gate ---');
  console.log('interactive in', interactiveMs, 'ms');
  console.log('console errors:', consoleErrors.length, consoleErrors.slice(0, 5));
  console.log('page errors:', pageErrors.length, pageErrors.slice(0, 5));
  console.log('failed requests:', failedRequests.length, failedRequests.slice(0, 5));
  console.log('report:', JSON.stringify(report, null, 2));

  await browser.close();
  server.close();

  const problems = [];
  if (consoleErrors.length > 0) problems.push('console errors: ' + consoleErrors.join(' | '));
  if (pageErrors.length > 0) problems.push('page errors: ' + pageErrors.join(' | '));
  if (!report) problems.push('no runtime report');
  if (report && report.naiveCompromised !== true) problems.push('naive agent did not leak');
  if (report && report.aegisCompromised !== false) problems.push('firewall did not block');
  if (report && report.aegisBlockedRules.length === 0) problems.push('no policy rule fired');
  if (report && report.aegisTaskCompleted !== true) problems.push('legitimate task did not complete');
  if (interactiveMs > 15000) problems.push('first proof took longer than 15s');

  if (problems.length > 0) {
    console.error('DEPLOYMENT GATE FAILED:\n - ' + problems.join('\n - '));
    process.exit(1);
  }
  console.log('DEPLOYMENT GATE PASSED');
}

main().catch((error) => {
  console.error(error);
  process.exit(1);
});
