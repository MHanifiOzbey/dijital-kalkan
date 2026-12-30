const fs = require('node:fs');
const vm = require('node:vm');
const sandbox = { URL, URLSearchParams, console };
vm.createContext(sandbox);
vm.runInContext(fs.readFileSync(__dirname + '/../chrome-extension/analyzer.js', 'utf8'), sandbox);
const analyze = sandbox.ScamDetectorAnalyzer.analyzeLink;

const tests = [
  ['Discord invite is an official domain', 'https://discord.gg/dJtCUFXUr9', 'safe'],
  ['Discord official subdomain', 'https://support.discord.com/hc/en-us', 'safe'],
  ['YouTube @ handle is normal', 'https://www.youtube.com/@OpenAI', 'safe'],
  ['Steam community is official', 'https://steamcommunity.com/id/example', 'safe'],
  ['9minecraft should not be branded phishing', 'https://www.9minecraft.net/mods', 'safe'],
  ['brand in registered domain', 'https://discord-security.test/login', 'suspicious'],
  ['brand typo', 'https://paypa1.test/login', 'suspicious'],
  ['official domain string used deceptively as subdomain', 'https://paypal.com.evil.test/login', 'suspicious'],
  ['userinfo deception', 'https://trusted.test@evil.test/login', 'danger'],
  ['IP host requires review', 'http://192.0.2.10/login', 'review'],
  ['shortener requires review', 'https://bit.ly/abc123', 'review'],
  ['redirect parameter requires review', 'https://trusted.test/redirect?url=https%3A%2F%2Fevil.test%2Flogin', 'review'],
  ['brand only in path is not suspicious', 'https://example.org/discord/login', 'safe'],
  ['plain HTTP alone is not phishing', 'http://example.org/about', 'safe'],
  ['punycode requires review', 'https://xn--pple-43d.example/login', 'review'],
  ['official Discord domain is not marked as an imitation', 'https://discord.com/login', 'safe'],
  ['brand-like subdomain on another root domain', 'https://paypal.secure-login.test/signin', 'suspicious'],
  ['URL with session parameter requires review', 'https://example.org/account?session_token=private-value', 'review'],
  ['URL with personal email query value requires review', 'https://example.org/profile?user=alice%40example.com', 'review']
];
let failed = 0;
for (const [name, url, expected] of tests) {
  const actual = analyze({ url, text: '' }).level;
  const ok = actual === expected;
  console.log(`${ok ? 'PASS' : 'FAIL'} ${name}: expected=${expected}, actual=${actual}`);
  if (!ok) failed++;
}
if (failed) process.exit(1);
console.log(`\n${tests.length} analyzer tests passed.`);
