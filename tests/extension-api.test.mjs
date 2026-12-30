import assert from 'node:assert/strict';
import handler from '../api/extension-analyze.js';

process.env.ALLOWED_EXTENSION_ORIGINS = 'chrome-extension://test-extension-id';
process.env.DEEPSEEK_API_KEY = 'test-deepseek-secret';
process.env.RENDER_SCANNER_TOKEN = 'a'.repeat(64);
process.env.RENDER_SCANNER_URL = 'https://scanner.example.test';

function createResponse() {
  return {
    headers: {}, statusCode: 200, body: null, ended: false,
    setHeader(name, value) { this.headers[name.toLowerCase()] = value; return this; },
    status(code) { this.statusCode = code; return this; },
    json(body) { this.body = body; return this; },
    end() { this.ended = true; return this; }
  };
}

const originalFetch = globalThis.fetch;
let scannerCalled = false;
let deepSeekCalled = false;
let scannerHeaders;
globalThis.fetch = async (url, options = {}) => {
  if (String(url).includes('/api/extension-scan-batch')) {
    scannerCalled = true;
    scannerHeaders = options.headers;
    return new Response(JSON.stringify({
      scanned: 1,
      results: [{
        index: 0,
        scanStatus: 'scanned',
        submittedUrl: 'https://sample.test/path',
        finalUrl: 'https://sample.test/path',
        httpStatus: 200,
        redirectCount: 0,
        technicalLevel: 'safe',
        findings: [],
        evidence: ['Sign in to continue'],
        signals: { formCount: 1, passwordField: true, credentialRequestText: true }
      }]
    }), { status: 200, headers: { 'content-type': 'application/json' } });
  }
  if (String(url).includes('api.deepseek.com')) {
    deepSeekCalled = true;
    assert.equal(JSON.parse(options.body).model, 'deepseek-flash', 'Current supported DeepSeek model ID must be used');
    return new Response(JSON.stringify({
      choices: [{
        finish_reason: 'stop',
        message: { content: JSON.stringify({ results: [{ index: 0, level: 'suspicious', reason: 'Test amaçlı şüpheli değerlendirme.' }] }) }
      }]
    }), { status: 200, headers: { 'content-type': 'application/json' } });
  }
  throw new Error(`Unexpected fetch URL: ${url}`);
};

try {
  const req = {
    method: 'POST',
    headers: { origin: 'chrome-extension://test-extension-id', 'x-forwarded-for': '203.0.113.7' },
    socket: { remoteAddress: '203.0.113.7' },
    body: {
      page: { host: 'sample.test', title: 'Untrusted title' },
      links: [
        { sourceIndex: 6, url: 'https://sample.test/path', localLevel: 'safe', localScore: 0, localFindings: [] },
        { sourceIndex: 7, url: 'https://sample.test/profile?user=alice%40example.com', localLevel: 'safe', localScore: 0, localFindings: [] }
      ]
    }
  };
  const res = createResponse();
  await handler(req, res);
  assert.equal(res.statusCode, 200);
  assert.equal(scannerCalled, true);
  assert.equal(deepSeekCalled, true);
  assert.equal(scannerHeaders['x-scanner-token'], 'a'.repeat(64));
  assert.equal(res.body.results[0].sourceIndex, 6);
  assert.equal(res.body.results[0].level, 'suspicious');
  assert.equal(res.body.scanned, 1);
  assert.equal(res.body.deepSeekAnalyzed, 1);
  assert.equal(res.body.skipped, 1, 'Sensitive personal-data URL should not be sent to remote scanner');

  const denied = createResponse();
  await handler({ method: 'POST', headers: { origin: 'https://evil.example' }, body: { links: [] }, socket: {} }, denied);
  assert.equal(denied.statusCode, 403);

  const originalFetchForFallback = globalThis.fetch;
  let fallbackDeepSeekCalled = false;
  globalThis.fetch = async (url, options = {}) => {
    if (String(url).includes('/api/extension-scan-batch')) return new Response(JSON.stringify({ error: 'scanner unavailable' }), { status: 503 });
    if (String(url).includes('api.deepseek.com')) {
      fallbackDeepSeekCalled = true;
      assert.equal(JSON.parse(options.body || '{}').model, 'deepseek-flash');
      return new Response(JSON.stringify({ choices: [{ finish_reason: 'stop', message: { content: JSON.stringify({ results: [{ index: 0, level: 'safe', reason: 'Yeterli sayfa kanıtı yok.' }] }) } }] }), { status: 200 });
    }
    throw new Error(`Unexpected fallback fetch URL: ${url}`);
  };
  const fallbackRes = createResponse();
  await handler({
    method: 'POST',
    headers: { origin: 'chrome-extension://test-extension-id', 'x-forwarded-for': '203.0.113.8' },
    socket: { remoteAddress: '203.0.113.8' },
    body: { page: { host: 'sample.test' }, links: [{ sourceIndex: 2, url: 'https://sample.test/account', localLevel: 'safe', localScore: 0, localFindings: [] }] }
  }, fallbackRes);
  globalThis.fetch = originalFetchForFallback;
  assert.equal(fallbackRes.statusCode, 200);
  assert.equal(fallbackDeepSeekCalled, true);
  assert.equal(fallbackRes.body.results[0].level, 'review', 'No Playwright page inspection must never be reported as safe');
  assert.match(fallbackRes.body.warning, /Playwright/);

  console.log('PASS extension API integration flow: origin gate, privacy filtering, Render token proxy, Playwright/DeepSeek mapping and safe fallback.');
} finally {
  globalThis.fetch = originalFetch;
}
