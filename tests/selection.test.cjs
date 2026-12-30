const fs = require('node:fs');
const vm = require('node:vm');
const sandbox = { URL, URLSearchParams, console };
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(__dirname + '/../chrome-extension/analyzer.js', 'utf8'), sandbox);
vm.runInContext(fs.readFileSync(__dirname + '/../chrome-extension/selection.js', 'utf8'), sandbox);
const select = sandbox.ScamDetectorSelection.selectDeepScanCandidates;
const items = [
  { url: 'https://safe.example.org/a', text: '', analysis: { level: 'safe', score: 0 } },
  { url: 'https://discord-security.example/login', text: '', analysis: { level: 'suspicious', score: 5 } },
  { url: 'https://discord-security.example/help', text: '', analysis: { level: 'suspicious', score: 5 } },
  { url: 'https://bit.ly/a1', text: '', analysis: { level: 'review', score: 2 } },
  { url: 'https://www.youtube.com/@openai', text: '', analysis: { level: 'safe', score: 0 } },
  { url: 'https://paypal.com.evil.test/login', text: '', analysis: { level: 'suspicious', score: 5 } },
  { url: 'https://steamcommunity.com/id/demo', text: '', analysis: { level: 'safe', score: 0 } },
  { url: 'https://private.example.org/?session_token=do-not-send', text: '', analysis: { level: 'review', score: 2 } },
  { url: 'https://example.net/profile/alice%40example.com', text: '', analysis: { level: 'safe', score: 0 } },
  { url: 'https://example.net/profile?user=5551234567', text: '', analysis: { level: 'safe', score: 0 } },
  { url: 'https://example.net/bad%escape', text: '', analysis: { level: 'safe', score: 0 } }
];
const selected = select(items, 4);
if (selected.length !== 4) throw new Error(`Expected 4 candidates, got ${selected.length}`);
if (selected[0].url !== items[1].url) throw new Error('Highest-risk item was not prioritized');
if (selected[0].sourceIndex !== 1) throw new Error('Source index was not preserved');
if (selected.filter(x => x.url.includes('discord-security.example')).length > 2) throw new Error('More than two URLs from one domain were selected');
if (selected.some(x => x.url.includes('session_token'))) throw new Error('A URL with a sensitive query parameter was sent for remote scanning');
if (selected.some(x => x.url.includes('alice%40example.com') || x.url.includes('5551234567'))) throw new Error('A URL containing likely personal data was sent for remote scanning');
console.log('PASS selection: four candidates, risk-first ordering, source index and URL diversity.');
