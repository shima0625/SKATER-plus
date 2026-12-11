const fs=require('fs'),vm=require('vm'),assert=require('assert');
let count=0;
for(const mode of ['current','exclude-accounts','include-accounts']){
 const all=fs.readFileSync('payload/googlefix-modes/'+mode+'/compat-script.js','utf8');const script=all.slice(all.lastIndexOf('(function () {\n    try {'));
 function run(url){const u=new URL(url),calls=[],pending=[];vm.runInNewContext(script,{location:{hostname:u.hostname,pathname:u.pathname,search:u.search,replace(v){calls.push(v)}},setTimeout(fn){pending.push(fn)}});assert.equal(calls.length,0);pending.forEach(fn=>fn());return calls;}
 const target='https://www.google.co.jp/search?q=%E7%8C%AB%26a+b&ie=UTF-8&oe=UTF-8&hl=ja&client=safari';
 for(const domain of ['com','co.jp','co.kr','co.uk','com.au','de','fr','ca','it','es','com.tw','co.in'])for(const prefix of ['','www.']){
  assert.deepEqual(run('https://'+prefix+'google.'+domain+'/search?q=%E7%8C%AB%26a+b&source=hp'),[target]);count++;
  assert.deepEqual(run('https://'+prefix+'google.'+domain+'.evil.example/search?q=a&source=hp'),[]);count++;
  for(const kind of ['tbm=isch','udm=2','tbm=vid','udm=7','tbm=nws','tbm=']) {
   assert.deepEqual(run('https://'+prefix+'google.'+domain+'/search?q=%E7%8C%AB&source=hp&'+kind),[]);count++;
   assert.deepEqual(run('https://'+prefix+'google.'+domain+'/search?'+kind+'&source=hp&q=a'),[]);count++;
  }
 }
 for(const url of [target,'https://accounts.google.com/search?q=a&source=hp','https://www.google.com/search?q=a&source=other','https://www.google.com/search?source=hp']){assert.deepEqual(run(url),[]);count++;}
}
console.log('PASS '+count+' routing cases across all 3 modes');

for(const mode of ['current-no-redirect','exclude-accounts-no-redirect','include-accounts-no-redirect']) {
 const script=fs.readFileSync('payload/googlefix-modes/'+mode+'/compat-script.js','utf8');
 for(const hostname of ['www.google.com','www.google.co.jp','accounts.google.com','example.com']) {
  const calls=[];const location={hostname,pathname:'/search',search:'?q=a&source=hp',replace(value){calls.push(value)}};
  const w={location};const context={window:w,location,setTimeout(){},clearTimeout(){},setInterval(){},clearInterval(){}};
  vm.runInNewContext(script,context);assert.deepEqual(calls,[]);count++;
 }
}
console.log('PASS '+count+' routing and redirect-OFF cases across all 6 combinations');
