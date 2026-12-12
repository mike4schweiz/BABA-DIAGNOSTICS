const scope='diagnostics:read';
const metadataPath='/.well-known/oauth-protected-resource/mcp';
const https=x=>{try{const u=new URL(x);return u.protocol==='https:'&&!u.username&&!u.password&&!u.hash&&!u.search}catch{return false}};
export function config(e){if(!https(e?.ISSUER)||!https(e?.RESOURCE)||!https(e?.JWKS_URL)||new URL(e.RESOURCE).pathname!=='/mcp')return null;if(new URL(e.JWKS_URL).origin!==new URL(e.ISSUER).origin)return null;return e;}
const decode=s=>{if(!/^[A-Za-z0-9_-]+$/.test(s))throw Error();const raw=atob(s.replace(/-/g,'+').replace(/_/g,'/'));if(btoa(raw).replace(/=+$/,'').replace(/\+/g,'-').replace(/\//g,'_')!==s)throw Error();return Uint8Array.from(raw,c=>c.charCodeAt(0))};
const parse=s=>JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(decode(s)));
export async function verify(token,e){try{if(typeof token!=='string'||token.length>8192)return 401;const parts=token.split('.');if(parts.length!==3)return 401;const [h,p,s]=parts;const head=parse(h),claims=parse(p);if(head.alg!=='RS256'||!['at+jwt','application/at+jwt'].includes(head.typ)||(typeof head.kid!=='string'||head.kid.length<1||head.kid.length>128)||head.crit!==undefined)return 401;const now=Math.floor(Date.now()/1000);if(claims.iss!==e.ISSUER||!(claims.aud===e.RESOURCE||Array.isArray(claims.aud)&&claims.aud.includes(e.RESOURCE))||!Number.isSafeInteger(claims.exp)||claims.exp<=now||!Number.isSafeInteger(claims.iat)||claims.iat>now+30||claims.exp-claims.iat>3600||claims.exp<=claims.iat||typeof claims.sub!=='string'||!claims.sub||typeof claims.client_id!=='string'||!claims.client_id||typeof claims.jti!=='string'||!claims.jti||(claims.nbf!==undefined&&(!Number.isSafeInteger(claims.nbf)||claims.nbf>now)))return 401;
let keys;try{keys=await getKeys(e,head.kid)}catch{return 503} 
const matches=keys.filter(k=>k.kid===head.kid&&k.kty==='RSA'&&(!k.alg||k.alg==='RS256')&&(!k.use||k.use==='sig')&&(!k.key_ops||Array.isArray(k.key_ops)&&k.key_ops.includes('verify'))&& !Object.hasOwn(k,'d'));if(matches.length!==1)return 401;const key=await crypto.subtle.importKey('jwk',matches[0],{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['verify']);if(key.algorithm.modulusLength<2048||key.algorithm.modulusLength>4096)return 401;if(!await crypto.subtle.verify('RSASSA-PKCS1-v1_5',key,decode(s),new TextEncoder().encode(h+'.'+p)))return 401;return typeof claims.scope==='string'&&claims.scope.split(' ').includes(scope)?200:403;}catch{return 401}}
export {scope,metadataPath};

const cache=new Map();
async function getKeys(e,kid){
 const id=JSON.stringify([e.ISSUER,e.JWKS_URL,e.RESOURCE]);
 let c=cache.get(id);if(!c){if(cache.size>=8)cache.delete(cache.keys().next().value);c={keys:[],expires:0,last:0,pending:null};cache.set(id,c)}
 const now=Date.now();if(c.pending)return c.pending;
 if(now<c.expires&&(c.keys.some(k=>k.kid===kid)||now-c.last<30000))return c.keys;
 if(now-c.last<30000){if(now<c.expires)return c.keys;throw Error('refresh cooldown')}
 c.last=now;c.pending=(async()=>{try{const keys=await load(e);c.keys=keys;c.expires=Date.now()+300000;return keys}catch(err){c.keys=[];c.expires=0;throw err}finally{c.pending=null}})();return c.pending;
}
async function load(e){const r=await fetch(e.JWKS_URL,{redirect:'error',signal:AbortSignal.timeout(4000)});if(!r.ok)throw Error("JWKS unavailable");const reader=r.body.getReader();let size=0,raw='';const decoder=new TextDecoder('utf-8',{fatal:true});while(true){const {done,value}=await reader.read();if(done)break;size+=value.length;if(size>65536){await reader.cancel();throw Error("JWKS unavailable")}raw+=decoder.decode(value,{stream:true})}raw+=decoder.decode();const keys=JSON.parse(raw).keys;if(!Array.isArray(keys))throw Error("JWKS unavailable");if(keys.length>64||keys.some(k=>!k||typeof k!=='object'))throw Error('invalid keys');return keys;}
