import {test} from 'node:test'
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {classifyBytes,originalSecurity,verifySecurity,verifyScriptBytes,verifyOfficialScript,verifyObservation} from '../scripts/pages_web01_readback.mjs'
const expected=Buffer.from('<!doctype html><html><body><main>original</main></body></html>')
const original=Buffer.from("/\n  X-Content-Type-Options: nosniff\n  Referrer-Policy: no-referrer\n  X-Frame-Options: DENY\n  X-Robots-Tag: noindex, nofollow\n  Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'\n")
const headers=originalSecurity(original),policy=headers['content-security-policy']
const script=Buffer.from('/* synthetic integrity fixture */')
const integrity='sha512-'+createHash('sha512').update(script).digest('base64')
const url='https://static.cloudflareinsights.com/beacon.min.js/v0123456789abcdef0123456789abcdef'
const config='{"version":"2024.11.0","token":"0123456789abcdef0123456789abcdef","r":1,"spa":1}'
const tag='<script type="text/javascript" src="'+url+'" integrity="'+integrity+'" data-cf-beacon=\''+config+'\' crossorigin="anonymous"></script>'
const inject=(value=tag)=>Buffer.from(expected.toString().replace('</body>',value+'\n</body>'))
const scope={custom:true,name:'index.html'}
const good=()=>classifyBytes(expected,inject(),scope)
test('exact native and custom; one reviewed insertion retains every original byte',()=>{
 assert.equal(classifyBytes(expected,expected,{custom:false,name:'index.html'}),null)
 assert.equal(classifyBytes(expected,expected,scope),null)
 assert.equal(good().url,url)
 for(const mode of [0,1,2])assert.equal(classifyBytes(expected,inject(tag.replace('"spa":1','"spa":'+mode)),scope).url,url)
 for(const mode of ['3','-1','1.5','"2"','null','{}','true'])assert.throws(()=>classifyBytes(expected,inject(tag.replace('"spa":1','"spa":'+mode)),scope),/CONFIG_FLAG_VALUE/)
 assert.equal(classifyBytes(expected,inject(tag.replace('type="text/javascript"','type="module"')),scope).url,url)
 assert.equal(good().actualBytes,inject().length)
 assert.equal(good().expectedBytes,expected.length)
 assert.notEqual(good().actualSha,good().expectedSha)
 verifyScriptBytes(good(),script)
 verifySecurity(headers,headers)
})
test('fail closed on native, non-HTML, any original change, duplicate or shifted insertion',()=>{
 for(const [body,s] of [[inject(),{custom:false,name:'index.html'}],[inject(),{custom:true,name:'asset.js'}],
   [Buffer.from(inject().toString().replace('original','modified')),scope],
   [inject(tag+tag),scope],[Buffer.from(expected.toString().replace('<main>',tag+'<main>')),scope],
   [inject(tag+'  '),scope],[Buffer.from(expected.toString().replace('original','')),scope]])
  assert.throws(()=>classifyBytes(expected,body,s),/WEB01_ANALYTICS_/)
})
test('reject script URL/attributes/config/SRI drift and extra script body',()=>{
 for(const value of [tag.replace('https:','http:'),tag.replace('static.cloudflareinsights.com','static.cloudflareinsights.com.evil.example'),
  tag.replace(url,url+'?x=1'),tag.replace('crossorigin="anonymous"','crossorigin="use-credentials"'),
  tag.replace('type="text/javascript"','type="application/javascript"'),tag.replace('<script ','<script onload="x" '),
  tag.replace('<script ','<script type="text/javascript" '),tag.replace('"r":1','"r":1,"r":1'),
  tag.replace('"r":1','"r":2'),tag.replace('"spa":1','"extra":1'),tag.replace('></script>','>alert(1)</script>'),
  tag.replace(integrity,'sha512-invalid'),tag.replace(' crossorigin',' async="true" crossorigin')])
  assert.throws(()=>classifyBytes(expected,inject(value),scope),/WEB01_ANALYTICS_/)
 assert.throws(()=>verifyScriptBytes(good(),Buffer.from('changed')),/SCRIPT_SRI/)
})
test('CSP and all original security response headers unchanged',()=>{
 for(const patch of [{'content-security-policy':policy+'; script-src https:'},
   {'x-robots-tag':'index'},{'x-frame-options':'SAMEORIGIN'},{'content-security-policy-report-only':policy}])
  assert.throws(()=>verifySecurity({...headers,...patch},headers),/LIVE_/)
 assert.throws(()=>originalSecurity(Buffer.from(original.toString().replace("script-src 'self'","script-src https:"))),/ORIGINAL_CSP/)
})
test('official SRI read must be 200, exact URL, exact script bytes and no redirect',async()=>{
 const reply=(patch={})=>({status:()=>200,url:()=>url,headers:()=>({}),body:async()=>script,dispose:async()=>{},...patch})
 let options
 await verifyOfficialScript({get:async(u,o)=>{assert.equal(u,url);options=o;return reply()}},good())
 assert.equal(options.maxRedirects,0)
 for(const r of [reply({status:()=>302}),reply({url:()=>url+'/wrong'}),reply({body:async()=>Buffer.from('bad')})])
  await assert.rejects(()=>verifyOfficialScript({get:async()=>r},good()),/WEB01_ANALYTICS_/)
})
const observation=()=>({violations:[{trusted:true,mainFrame:true,disposition:'enforce',directive:'script-src-elem',policy,url}],
 issues:[{url,reportOnly:false,directive:'script-src-elem'}],failures:[{url,error:'net::ERR_BLOCKED_BY_CSP'}],
 networkFailures:[{url,reason:'csp',error:''}],
 consoleErrors:[],jsErrors:0,badResponses:0,documentErrors:0,documentCount:1,beaconElements:1,
 statsRequests:0,beaconResponses:0,beaconNetwork:0,beaconParsed:0})
test('exact enforcing CSP event, no execution or analytics traffic',()=>{
 assert.equal(verifyObservation(observation(),good(),policy),'BLOCKED_BY_CSP')
 const o=observation();o.violations[0].url=new URL(url).origin
 assert.equal(verifyObservation(o,good(),policy),'BLOCKED_BY_CSP')
 const correlated=observation()
 correlated.failures=[{url,error:'net::ERR_FAILED'}]
 correlated.networkFailures=[{url,reason:'csp',error:'net::ERR_FAILED'}]
 assert.equal(verifyObservation(correlated,good(),policy),'BLOCKED_BY_CSP')
 for(const failure of [{url,reason:'other',error:'net::ERR_FAILED'},
  {url:'https://unknown.example',reason:'csp',error:'net::ERR_FAILED'},
  {url,reason:undefined,error:'net::ERR_ABORTED'}])
  assert.throws(()=>verifyObservation({...correlated,networkFailures:[failure]},good(),policy),/WEB01_ANALYTICS_/)
})
test('no generic exemption: wrong URL, report-only, untrusted, unrelated errors or actual execution fail',()=>{
 for(const patch of [{violations:[]},{issues:[]},{violations:[{...observation().violations[0],trusted:false}]},
  {violations:[{...observation().violations[0],disposition:'report'}]},
  {violations:[{...observation().violations[0],url:'https://other.example'}]},
  {issues:[{...observation().issues[0],url:'https://other.example'}]},
  {networkFailures:[]},{failures:[{url:'https://other.example',error:'net::ERR_FAILED'}]},{failures:[{url,error:'net::ERR_FAILED'},{url,error:'net::ERR_FAILED'}]},{consoleErrors:['unknown CSP error']},
  {jsErrors:1},{badResponses:1},{documentErrors:1},{statsRequests:1},{beaconResponses:1},{beaconNetwork:1},{beaconParsed:1},{beaconElements:0}])
  assert.throws(()=>verifyObservation({...observation(),...patch},good(),policy),/WEB01_ANALYTICS_/)
 const native={...observation(),violations:[],issues:[],failures:[],networkFailures:[],beaconElements:0}
 assert.equal(verifyObservation(native,null,policy),'NOT_PRESENT')
 assert.throws(()=>verifyObservation(observation(),null,policy),/BROWSER_UNEXPECTED_ERROR/)
})
