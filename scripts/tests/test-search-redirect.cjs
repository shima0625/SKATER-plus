const fs = require('fs'), vm = require('vm'), assert = require('assert');
const script = fs.readFileSync(__dirname + '/../../payload/search-redirect/compat-script.js', 'utf8');
function run(url) {
  const u = new URL(url), calls = [], pending = [];
  const location = {hostname:u.hostname, pathname:u.pathname, search:u.search,
    replace(value) { calls.push(value); }};
  vm.runInNewContext(script, {location, setTimeout(fn) { pending.push(fn); }});
  assert.equal(calls.length, 0, 'must defer native-frame navigation');
  pending.forEach(fn => fn());
  return calls;
}
const canonical = 'https://www.google.co.jp/search?q=%E7%8C%AB%26a+b&ie=UTF-8&oe=UTF-8&hl=ja&client=safari';
assert.deepEqual(run('https://www.google.com/search?q=%E7%8C%AB%26a+b&source=hp&oq=x'), [canonical]);
assert.deepEqual(run(canonical), [], 'no redirect loop');
assert.deepEqual(run('https://www.google.co.jp/search?source=hp&q=a'), ['https://www.google.co.jp/search?q=a&ie=UTF-8&oe=UTF-8&hl=ja&client=safari']);
for (const url of ['https://accounts.google.com/search?q=a&source=hp',
 'https://www.google.com.evil.example/search?q=a&source=hp',
 'https://www.google.com/search?q=a&source=other',
 'https://www.google.com/search?source=hp',
 'https://www.google.com/?q=a&source=hp']) assert.deepEqual(run(url), []);
console.log('8 redirect cases passed (routing only; not legacy-engine compatibility).');

for (const domain of ['com','co.jp','co.kr','co.uk','com.au','de','fr','ca','it','es','com.tw','co.in']) {
 for (const prefix of ['', 'www.']) {
  assert.deepEqual(run('https://' + prefix + 'google.' + domain + '/search?q=%E7%8C%AB%26a+b&source=hp'), [canonical]);
  assert.deepEqual(run('https://' + prefix + 'google.' + domain + '.evil.example/search?q=a&source=hp'), []);
 }
}
console.log('48 regional-domain and lookalike-host cases passed.');
