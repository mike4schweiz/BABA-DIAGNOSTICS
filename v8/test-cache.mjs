import worker from './worker.mjs';import assert from 'node:assert/strict';
const env={ISSUER:'https://issuer.test',RESOURCE:'https://example.test/mcp',JWKS_URL:'https://issuer.test/keys'};
const pair=await crypto.subtle.generateKey({name:'RSASSA-PKCS1-v1_5',modulusLength:2048,publicExponent:new Uint8Array([1,0,1]),hash:'SHA-256'},true,['sign','verify']);const jwk={...await crypto.subtle.exportKey('jwk',pair.publicKey),kid:'test',alg:'RS256',use:'sig'};let keys=[jwk], hits=0, fail=false;globalThis.fetch=async url=>{assert.equal(url,env.JWKS_URL);hits++;return fail?new Response('',{status:503}):Response.json({keys})};
const b=x=>Buffer.from(JSON.stringify(x)).toString('base64url');const now=Math.floor(Date.now()/1000);async function sign(over={},head={}){const h=b({alg:'RS256',typ:'at+jwt',kid:'test',...head}),p=b({iss:env.ISSUER,aud:env.RESOURCE,exp:now+300,iat:now,sub:'test',client_id:'test',jti:'test',scope:'diagnostics:read',...over});return h+'.'+p+'.'+Buffer.from(await crypto.subtle.sign('RSASSA-PKCS1-v1_5',pair.privateKey,new TextEncoder().encode(h+'.'+p))).toString('base64url')}
const good=await sign();const rpc=(method,params)=>({jsonrpc:'2.0',id:1,method,params});const call=(body=rpc('ping'),opts={})=>worker.fetch(new Request('https://example.test'+(opts.path??'/mcp'),{method:opts.method??'POST',headers:{'Content-Type':'application/json',Accept:'application/json, text/event-stream',Authorization:'Bearer '+good,...opts.headers},body:opts.method==='GET'||opts.method==='DELETE'?undefined:typeof body==='string'?body:JSON.stringify(body)}),opts.env??env);let n=0;async function test(name,fn){await fn();console.log('PASS '+name);n++}const status=(r,s)=>assert.equal(r.status,s);

const realNow=Date.now;let offset=0;Date.now=()=>realNow()+offset;
await test('concurrent fetch coalesced',async()=>{const rs=await Promise.all([call(),call(),call()]);rs.forEach(r=>status(r,200));assert.equal(hits,1)});
await test('cache hit',async()=>{status(await call(),200);assert.equal(hits,1)});
await test('unknown kid cooldown',async()=>{status(await call(undefined,{headers:{Authorization:'Bearer '+await sign({},{kid:'new'})}}),401);assert.equal(hits,1)});
await test('rotation refresh',async()=>{offset=31000;keys=[{...jwk,kid:'new'}];status(await call(undefined,{headers:{Authorization:'Bearer '+await sign({},{kid:'new'})}}),200);assert.equal(hits,2)});
await test('removed key rejected',async()=>status(await call(),401));
await test('expired cache outage fails closed',async()=>{offset=340000;fail=true;const fresh=await sign({iat:now+340,exp:now+640},{kid:'new'});status(await call(undefined,{headers:{Authorization:'Bearer '+fresh}}),503);assert.equal(hits,3)});
await test('outage cooldown',async()=>{const fresh=await sign({iat:now+340,exp:now+640},{kid:'new'});status(await call(undefined,{headers:{Authorization:'Bearer '+fresh}}),503);assert.equal(hits,3)});
await test('recovery',async()=>{offset=371000;fail=false;const fresh=await sign({iat:now+371,exp:now+671},{kid:'new'});status(await call(undefined,{headers:{Authorization:'Bearer '+fresh}}),200);assert.equal(hits,4)});
Date.now=realNow;console.log(`${n} tests passed`);
