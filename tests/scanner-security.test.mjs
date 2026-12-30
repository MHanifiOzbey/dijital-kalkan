import assert from 'node:assert/strict';
import { validateScanUrl, isPublicIp } from '../render-scanner/security.js';

const good = validateScanUrl('https://example.org/path#fragment');
assert.equal(good.hash, '');
assert.equal(good.hostname, 'example.org');

for (const url of [
  'file:///etc/passwd',
  'javascript:alert(1)',
  'http://localhost/admin',
  'http://127.0.0.1/',
  'http://2130706433/',
  'http://[::1]/',
  'http://printer.local/',
  'http://metadata.google.internal/',
  'https://example.org:8443/',
  'https://user:pass@example.org/',
  'https://example.org/?access_token=secret'
]) {
  assert.throws(() => validateScanUrl(url), undefined, `Expected rejection: ${url}`);
}

assert.equal(isPublicIp('8.8.8.8'), true);
assert.equal(isPublicIp('1.1.1.1'), true);
for (const ip of ['127.0.0.1', '10.0.0.1', '192.168.1.1', '169.254.169.254', '172.16.0.1', '224.0.0.1', '::1', 'fe80::1', 'fc00::1']) {
  assert.equal(isPublicIp(ip), false, `Expected private/reserved rejection: ${ip}`);
}
console.log('PASS scanner URL and IP policy tests.');
