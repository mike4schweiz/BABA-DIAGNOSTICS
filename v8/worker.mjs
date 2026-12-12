import {config,verify,scope,metadataPath} from './auth.mjs';
const versions=['2025-03-26','2025-06-18','2025-11-25'];
const version='0.8.0';
const values=Object.freeze({ping:'pong',status:'diagnostic only; no device connected',version,test_message:'BABA diagnostic OK'});
const tools=Object.keys(values).map(name=>({name,description:'Synthetic diagnostic: '+name,inputSchema:{type:'object',properties:{},additionalProperties:false},annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:false}}));
const obj=x=>x!==null&&typeof x==='object'&&!Array.isArray(x);
const empty=x=>obj(x)&&Object.keys(x).length===0;
const headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'};
const response=(status,extra={})=>new Response(null,{status,headers:{...headers,...extra}});
const json=(body,status=200)=>Response.json(body,{status,headers});
export default {async fetch(req,env){
 const u=new URL(req.url),e=config(env);
 if(req.headers.has('Origin'))return response(403);
 if(!e)return response(503);
 if(u.origin!==new URL(e.RESOURCE).origin)return response(421);
 if(u.pathname===metadataPath||u.pathname==='/.well-known/oauth-protected-resource')return req.method==='GET'?json({resource:e.RESOURCE,authorization_servers:[e.ISSUER],scopes_supported:[scope],bearer_methods_supported:['header']}):response(405,{Allow:'GET'});
 if(u.pathname!=='/mcp')return response(404);
 const challenge='Bearer resource_metadata="'+u.origin+metadataPath+'", scope="'+scope+'"';
 const token=/^Bearer ([^ ]+)$/i.exec(req.headers.get('Authorization')??'');
 const auth=token?await verify(token[1],e):401;
 if(auth!==200)return response(auth,auth===503?{'Retry-After':'5'}:{'WWW-Authenticate':challenge+(auth===403?', error="insufficient_scope"':token?', error="invalid_token"':'')});
 if(req.method!=='POST')return response(405,{Allow:'POST'});
 if(req.headers.get('Content-Type')?.split(';')[0].trim().toLowerCase()!=='application/json')return response(415);
 const accept=(req.headers.get('Accept')??'').split(',').map(x=>x.trim().toLowerCase());
 if(!['application/json','text/event-stream'].every(t=>accept.some(x=>x===t)))return response(406);
 const pv=req.headers.get('MCP-Protocol-Version');if(pv&&!versions.includes(pv))return response(400);
 const len=req.headers.get('Content-Length');if(len!==null&&(!/^\d+$/.test(len)||Number(len)>8192))return response(413);
 let raw='',size=0;const reader=req.body?.getReader();const decoder=new TextDecoder('utf-8',{fatal:true});
 try{if(reader){while(true){const {done,value}=await reader.read();if(done)break;size+=value.byteLength;if(size>8192){await reader.cancel();return response(413);}raw+=decoder.decode(value,{stream:true});}raw+=decoder.decode();}}catch{return response(400);}
 let m;try{m=JSON.parse(raw)}catch{return json({jsonrpc:'2.0',id:null,error:{code:-32700,message:'Parse error'}},400)}
 if(obj(m)&&m.jsonrpc==='2.0'&&!Object.hasOwn(m,'method')&&(Object.hasOwn(m,'result')!==Object.hasOwn(m,'error'))&&(typeof m.id==='string'||Number.isSafeInteger(m.id)))return response(202);
 const valid=obj(m)&&m.jsonrpc==='2.0'&&typeof m.method==='string'&&m.method.length>0;
 const hasId=valid&&Object.hasOwn(m,'id');const id=hasId&&(typeof m.id==='string'||Number.isSafeInteger(m.id))?m.id:null;
 const err=(code,message)=>json({jsonrpc:'2.0',id,error:{code,message}});
 const ok=result=>json({jsonrpc:'2.0',id,result});
 if(!valid||(hasId&&id===null))return err(-32600,'Invalid request');
 if(!hasId)return response(202); // notifications never execute tools or return RPC responses
 if(Object.hasOwn(m,'params')&&!obj(m.params))return err(-32602,'Invalid parameters');
 const p=m.params??{};
 switch(m.method){
 case 'initialize':if(typeof p.protocolVersion!=='string'||!obj(p.capabilities)||!obj(p.clientInfo)||typeof p.clientInfo.name!=='string'||typeof p.clientInfo.version!=='string')return err(-32602,'Invalid initialization');return ok({protocolVersion:versions.includes(p.protocolVersion)?p.protocolVersion:versions.at(-1),capabilities:{tools:{}},serverInfo:{name:'baba-diagnostics',version}});
 case 'ping':if(!empty(p)&&!(Object.keys(p).length===1&&obj(p._meta)))return err(-32602,'Invalid parameters');return ok({});
 case 'tools/list':if(Object.keys(p).some(k=>k!=='_meta'&&k!=='cursor')||Object.hasOwn(p,'cursor')|| (Object.hasOwn(p,'_meta')&&!obj(p._meta)))return err(-32602,'Invalid parameters');return ok({tools});
 case 'tools/call':if((Object.hasOwn(p,'_meta')&&!obj(p._meta))||!Object.hasOwn(values,p.name)||typeof p.name!=='string'||!empty(Object.hasOwn(p,'arguments')?p.arguments:{})||Object.keys(p).some(k=>!['name','arguments','_meta'].includes(k)))return err(-32602,'Unknown tool or invalid arguments');return ok({content:[{type:'text',text:values[p.name]}]});
 default:return err(-32601,'Method not found');}
}};
