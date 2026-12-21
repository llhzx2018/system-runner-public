/* WEB01 exact anonymous readback, including only a strictly verified
 * Cloudflare Web Analytics insertion. Never block a request or rewrite HTML.
 * Native host, other files, production upload and original CSP remain exact.
 */
import {createHash} from 'node:crypto'
const fail = code => { throw Error('WEB01_ANALYTICS_'+code) }
const need = (ok,code) => { if(!ok)fail(code) }
export const digest = bytes => createHash('sha256').update(bytes).digest('hex')
const urlPattern=/^https:\/\/static\.cloudflareinsights\.com\/beacon\.min\.js(?:\/v[0-9a-f]{16,100})?$/
const sriPattern=/^sha512-([A-Za-z0-9+/]{86}==)$/
const fields=['crossorigin','data-cf-beacon','integrity','src','type']
const cfgFields=['r','spa','token','version']
const policyName='content-security-policy'
const originOf=url=>new URL(url).origin

// Exact frozen _headers policy at the homepage. No generic normalization,
// fallback, duplicate headers or widening of the CSP is permitted.
export function originalSecurity(raw){
 const lines=raw.toString('utf8').split(/\r?\n/)
 need(lines.shift()==='/', 'ORIGINAL_HEADER_SCOPE')
 const headers={}
 for(const line of lines){
  if(!line)continue
  const m=/^  ([A-Za-z-]+): ([^\r\n]+)$/.exec(line)
  need(m&&!Object.hasOwn(headers,m[1].toLowerCase()),'ORIGINAL_HEADER_FORMAT')
  headers[m[1].toLowerCase()]=m[2]
 }
 for(const key of [policyName,'x-content-type-options','x-robots-tag','referrer-policy','x-frame-options'])
  need(typeof headers[key]==='string','ORIGINAL_HEADER_MISSING')
 need(headers['x-content-type-options']==='nosniff'&&
      /(?:^|,\s*)noindex(?:,|$)/i.test(headers['x-robots-tag']),'ORIGINAL_SECURITY')
 const directives=new Map()
 for(const value of headers[policyName].split(';').map(v=>v.trim()).filter(Boolean)){
  const [name,...parts]=value.split(/\s+/)
  need(!directives.has(name),'ORIGINAL_CSP_DUPLICATE')
  directives.set(name,parts.join(' '))
 }
 need(directives.get('script-src')==="'self'"&&
      (!directives.has('script-src-elem')||directives.get('script-src-elem')==="'self'"),
      'ORIGINAL_CSP_NOT_SELF_ONLY')
 return headers
}
export function verifySecurity(headers,expected){
 for(const key of Object.keys(expected))
  need(headers[key]===expected[key],'LIVE_SECURITY_HEADER')
 need(!Object.hasOwn(headers,'content-security-policy-report-only'),'LIVE_REPORT_ONLY')
}

function attrsOf(tag){
 const m=/^<script([ \t]+[\s\S]*?)><\/script>$/.exec(tag)
 need(m,'ELEMENT')
 let tail=m[1], attrs={}
 while(tail.length){
  const a=/^[ \t]+([a-z][a-z-]*)=(?:"([^"\r\n]*)"|'([^'\r\n]*)')/.exec(tail)
  need(a&&!Object.hasOwn(attrs,a[1]),'ATTRIBUTE')
  attrs[a[1]]=a[2]??a[3]
  tail=tail.slice(a[0].length)
 }
 need(Object.keys(attrs).sort().join()===fields.join(),'ATTRIBUTE_SET')
 // Fixed, public-only denial details; never log config values or response HTML.
 // Actual Chromium navigation on the existing official host (Run
 // 50806032753) uses the module form. Both reviewed forms still require
 // identical original bytes, the fixed URL/SRI and actual CSP refusal.
 need(['text/javascript','module'].includes(attrs.type),'SCRIPT_TYPE_UNREVIEWED')
 need(attrs.crossorigin==='anonymous','CROSSORIGIN')
 if(!urlPattern.test(attrs.src)){
  let kind='UNREVIEWED'
  try{
   const u=new URL(attrs.src)
   if(u.protocol==='https:'&&u.host==='static.cloudflareinsights.com'&&
      !u.username&&!u.password&&!u.search&&!u.hash&&
      /^\/beacon\.min\.js\/[A-Za-z0-9._-]{1,100}$/.test(u.pathname)){
    // The official public script path alone is not a credential or identifier.
    console.error('PUBLIC_BEACON_VERSION_PATH='+u.pathname)
    kind='VERSION_PATH'
   }
  }catch{}
  fail('SCRIPT_URL_'+kind)
 }
 need(sriPattern.test(attrs.integrity),'SCRIPT_SRI_FORMAT')
 // Parse the actual flat JSON object, not a specific serializer's formatting.
 // No escaped keys or values, duplicate keys, extra fields or nested objects.
 const cfg=attrs['data-cf-beacon']
 need(typeof cfg==='string'&&cfg.length<=512&&!cfg.includes('\\'),'CONFIG_ENCODING')
 let data
 try{data=JSON.parse(cfg)}catch{fail('CONFIG_JSON')}
 need(data&&typeof data==='object'&&!Array.isArray(data)&&
      Object.keys(data).sort().join()===cfgFields.join(),'CONFIG_SHAPE')
 const keys=[...cfg.matchAll(/"([A-Za-z0-9_]+)"\s*:/g)].map(m=>m[1]).sort()
 need(keys.join()===cfgFields.join(),'CONFIG_DUPLICATE_OR_UNKNOWN_KEY')
 need(typeof data.version==='string'&&/^\d{1,4}(?:\.\d{1,4}){1,3}$/.test(data.version),'CONFIG_VERSION')
 need(typeof data.token==='string'&&/^[A-Za-z0-9_-]{16,128}$/.test(data.token),'CONFIG_TOKEN_FORMAT')
 // Cloudflare documents SPA tracking as a configuration option, not a
 // boolean-only wire format. Automatic module injection uses numeric mode
 // 2 in public deployments (including the 2024.11 beacon family).
 // Accept reviewed numeric modes, not arbitrary numbers/strings/fields.
 // r remains the existing binary provider flag; its internal semantics
 // are not part of our security decision. Actual SRI and CSP enforcement
 // with zero execution/network evidence remain mandatory.
 need([0,1].includes(data.r)&&[0,1,2].includes(data.spa),'CONFIG_FLAG_VALUE')
 return {url:attrs.src,integrity:attrs.integrity}
}

// An insertion at the existing closing body boundary, optionally with one
// LF separator, is the only reviewed transformation. Every original byte
// must survive; an exact native response is never treated as transformed.
export function classifyBytes(expected,actual,{custom,name}){
 if(expected.equals(actual))return null
 need(custom&&name==='index.html','EXACT_FILE_BYTES')
 const length=actual.length-expected.length
 need(length>0&&length<=2048,'DELTA_SIZE')
 const boundary=Buffer.from('</body>')
 const offset=expected.indexOf(boundary)
 need(offset>=0&&offset===expected.lastIndexOf(boundary),'ORIGINAL_BODY_BOUNDARY')
 need(actual.subarray(0,offset).equals(expected.subarray(0,offset))&&
      actual.subarray(offset+length).equals(expected.subarray(offset)),'ORIGINAL_BYTES')
 let added=actual.subarray(offset,offset+length)
 let tag=added.toString('utf8')
 need(Buffer.from(tag).equals(added),'UTF8')
 // A single explicitly reviewed line separator is allowed, never arbitrary
 // whitespace or general HTML normalization.
 if(tag.startsWith('\n'))tag=tag.slice(1)
 else if(tag.endsWith('\n'))tag=tag.slice(0,-1)
 const beacon=attrsOf(tag)
 return {...beacon,expectedBytes:expected.length,actualBytes:actual.length,
   expectedSha:digest(expected),actualSha:digest(actual)}
}
export function verifyScriptBytes(beacon,bytes){
 need(bytes.length>0&&bytes.length<=2_000_000,'SCRIPT_SIZE')
 need('sha512-'+createHash('sha512').update(bytes).digest('base64')===beacon.integrity,'SCRIPT_SRI')
}
export async function verifyOfficialScript(request,beacon){
 need(urlPattern.test(beacon.url)&&sriPattern.test(beacon.integrity),'SOURCE_OR_SRI')
 const response=await request.get(beacon.url,{maxRedirects:0,timeout:25000,headers:{'Accept-Encoding':'identity'}})
 try{
  need(response.status()===200&&response.url()===beacon.url,'SCRIPT_RESPONSE')
  const declared=Number(response.headers()['content-length'])
  need(!Number.isFinite(declared)||declared<=2_000_000,'SCRIPT_SIZE')
  verifyScriptBytes(beacon,await response.body())
 }finally{await response.dispose()}
}

function knownCspText(value,url){
 const quote="'"+url+"'"
 const suffix=' Note that \'script-src-elem\' was not explicitly set, so \'script-src\' is used as a fallback.'
 const first='Loading the script '+quote+' violates the following Content Security Policy directive: "script-src \'self\'".'
 const second='Refused to load the script '+quote+' because it violates the following Content Security Policy directive: "script-src \'self\'".'
 return [first,second].some(prefix=>[prefix,prefix+suffix,prefix+' The action has been blocked.',prefix+suffix+' The action has been blocked.'].includes(value.trim()))
}
export function verifyObservation(obs,beacon,policy){
 need(!obs.jsErrors,'BROWSER_JS_ERROR')
 need(!obs.badResponses,'BROWSER_HTTP_ERROR')
 need(!obs.documentErrors,'BROWSER_DOCUMENT_ERROR')
 if(!beacon){
  need(obs.violations.length===0&&obs.issues.length===0&&obs.failures.length===0&&!(obs.networkFailures||[]).length&&obs.consoleErrors.length===0&&obs.documentCount>0&&!obs.statsRequests,'BROWSER_UNEXPECTED_ERROR')
  return 'NOT_PRESENT'
 }
 const url=beacon.url
 const exactIssues=obs.issues.filter(x=>x.url===url&&x.reportOnly===false&&
    x.directive==='script-src-elem')
 need(obs.violations.length>0&&obs.violations.every(v=>v.trusted&&v.mainFrame&&v.disposition==='enforce'&&
      v.directive==='script-src-elem'&&v.policy===policy&&
      (v.url===url||(v.url===originOf(url)&&exactIssues.length>0))),'CSP_EVENT')
 need(exactIssues.length>0&&obs.issues.length===exactIssues.length,'CSP_AUDIT')
 // Chromium can expose a generic failure to Playwright. Require the
 // corresponding exact network-layer CSP reason before classifying it.
 const networkFailures=obs.networkFailures||[]
 const cspFailures=networkFailures.filter(f=>f.url===url&&f.reason==='csp')
 need(networkFailures.every(f=>f.url===url&&f.reason==='csp'),'NETWORK_FAILURE')
 // CDP loadingFailed.blockedReason is the authoritative failure cause;
 // Playwright's string is an adapter-dependent presentation. Match the
 // complete failure inventories one-to-one for the exact verified URL.
 // Every failed resource must be accounted for, including repeated URLs.
 need(obs.failures.length===cspFailures.length&&
      obs.failures.every(f=>f.url===url),'RESOURCE_FAILURE')
 need(obs.consoleErrors.every(msg=>knownCspText(msg,url)),'CONSOLE_ERROR')
 need(!obs.statsRequests&&!obs.beaconResponses&&!obs.beaconNetwork&&!obs.beaconParsed,'BEACON_EXECUTION_OR_NETWORK')
 need(obs.beaconElements>0&&obs.documentCount>0,'BEACON_DOCUMENT')
 return 'BLOCKED_BY_CSP'
}

// Real Chromium observations. No request interception, policy override,
// response modification, console suppression, or synthetic CSP event.
export async function watchBrowser(page,policy,verifyDocument){
 const context=page.context(),cdp=await context.newCDPSession(page)
 const obs={violations:[],issues:[],failures:[],consoleErrors:[],jsErrors:0,badResponses:0,
   documentErrors:0,documentCount:0,beaconElements:0,statsRequests:0,beaconResponses:0,
   beaconNetwork:0,beaconParsed:0}
 const pending=[],net=new Map(),extra=new Set(),documents=[],requests=[],responses=[],parsed=[],networkFailures=[]
 const analytics=url=>{
  try{const u=new URL(url)
   return (u.hostname==='cloudflareinsights.com'||u.hostname.endsWith('.cloudflareinsights.com')||
      /\/cdn-cgi\/(?:rum|zaraz)(?:\/|$)/.test(u.pathname))
  }catch{return false}
 }
 await page.exposeBinding('__vfExactCspObservation',(source,v)=>{
  obs.violations.push({...v,mainFrame:source.frame===page.mainFrame()})
 })
 await page.addInitScript(()=>{
  addEventListener('securitypolicyviolation',e=>{
   window.__vfExactCspObservation({trusted:e.isTrusted,url:e.blockedURI,directive:e.effectiveDirective,
      disposition:e.disposition,policy:e.originalPolicy})
  })
 })
 cdp.on('Audits.issueAdded',({issue})=>{
  if(issue.code==='ContentSecurityPolicyIssue'){
   const x=issue.details.contentSecurityPolicyIssueDetails
   obs.issues.push({url:x?.blockedURL,directive:x?.violatedDirective,reportOnly:x?.isReportOnly})
  }
 })
 cdp.on('Network.requestWillBeSent',e=>{
  net.set(e.requestId,e.request.url)
  requests.push(e.request.url)
 })
 cdp.on('Network.requestWillBeSentExtraInfo',e=>extra.add(e.requestId))
 cdp.on('Network.loadingFailed',e=>networkFailures.push({id:e.requestId,reason:e.blockedReason,error:e.errorText}))
 cdp.on('Debugger.scriptParsed',e=>parsed.push(e.url))
 page.on('pageerror',()=>obs.jsErrors++)
 page.on('console',m=>{if(m.type()==='error')obs.consoleErrors.push(m.text())})
 context.on('request',r=>requests.push(r.url()))
 context.on('requestfailed',r=>obs.failures.push({url:r.url(),error:r.failure()?.errorText}))
 context.on('response',r=>{
  responses.push(r.url())
  if(r.status()>=400)obs.badResponses++
  if(r.request().isNavigationRequest()&&r.request().frame()===page.mainFrame()){
   pending.push((async()=>{
    try{
     const document=await verifyDocument(r)
     documents.push(document)
     obs.documentCount++
     if(document)obs.beaconElements++
    }catch(e){obs.documentErrors++;const code=String(e.message);console.error('DOCUMENT_CHECK_DENIED;KIND='+( /^WEB01_ANALYTICS_[A-Z_]+$/.test(code)?code:'DOCUMENT_CHECK_FAILED'))}
   })())
  }
 })
 await cdp.send('Network.enable')
 await cdp.send('Audits.enable')
 await cdp.send('Debugger.enable')
 return async()=>{
  await Promise.all(pending)
  const beacon=documents[0]??null
  // The actual browser navigation, not a different HTTP client's response,
  // determines which exact CSP event may be recognized. Never force the
  // request UA or intercept/modify the response to manufacture evidence.
  need(documents.length>0&&documents.every(d=>JSON.stringify(d)===JSON.stringify(beacon)),
    'BROWSER_DOCUMENT_STATE_CHANGED')
  const exact=url=>beacon&&url===beacon.url
  obs.statsRequests=requests.filter(url=>analytics(url)&&!exact(url)).length
  obs.networkFailures=networkFailures.map(f=>({url:net.get(f.id),reason:f.reason,error:f.error}))
  obs.beaconResponses=responses.filter(exact).length
  obs.beaconParsed=parsed.filter(exact).length
  for(const [id,url] of net)if(exact(url)&&extra.has(id))obs.beaconNetwork++
  try{
   const status=verifyObservation(obs,beacon,policy)
   return {status,beacon}
  }catch(e){
   console.error('BROWSER_SECURITY_DENIED;COUNTS='+JSON.stringify({
     documents:obs.documentCount,documentErrors:obs.documentErrors,violations:obs.violations.length,
     auditIssues:obs.issues.length,resourceFailures:obs.failures.length,consoleErrors:obs.consoleErrors.length,
     jsErrors:obs.jsErrors,httpErrors:obs.badResponses,statsRequests:obs.statsRequests,
     beaconResponses:obs.beaconResponses,beaconNetwork:obs.beaconNetwork,beaconParsed:obs.beaconParsed,
     verifiedBeacon:!!beacon,
     exactCspNetworkFailures:obs.networkFailures.filter(f=>exact(f.url)&&f.reason==='csp').length}))
   throw e
  }finally{await cdp.detach()}
 }
}
