import test from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync,readdirSync,readFileSync,statSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {createApp} from './server.mjs';
const origin='http://127.0.0.1:8787';
const password='test-only-unique-password!';
const dir=()=>mkdtempSync(join(tmpdir(),'assetgrid-e2e-'));
async function start(dataDir,bootstrap=true,secureCookies=false){
 const app=createApp({dataDir,origin:secureCookies?'https://assets.example.test':origin,secureCookies,bootstrapUsername:bootstrap?'rootadmin':'',bootstrapPassword:bootstrap?password:''});
 await new Promise(r=>app.server.listen(0,'127.0.0.1',r));const base='http://127.0.0.1:'+app.server.address().port;
 async function request(path,method='GET',data,session,override={}){
  const headers={origin:secureCookies?'https://assets.example.test':origin};if(session){headers.cookie=session.cookie;headers['x-csrf-token']=session.csrf}
  if(data!==undefined)headers['content-type']='application/json';
  const response=await fetch(base+path,{method,headers:{...headers,...override},body:data===undefined?undefined:JSON.stringify(data)});const type=response.headers.get('content-type')||'';return {status:response.status,headers:response.headers,body:type.includes('json')?await response.json():await response.text()}
 }
 async function login(name='rootadmin',pw=password){const x=await request('/api/login','POST',{username:name,password:pw});assert.equal(x.status,200,JSON.stringify(x.body));return {cookie:x.headers.get('set-cookie').split(';')[0],csrf:x.body.csrf,user:x.body.user,header:x.headers.get('set-cookie')}}
 return {app,request,login};
}
test('bootstrap requires explicit password, no default, and verifies local-only data permissions',async()=>{
 const data=dir();try{assert.throws(()=>createApp({dataDir:data}),/Initialize an admin/);const s=await start(data);try{assert.equal(statSync(data).mode&0o777,0o700);assert.equal(statSync(join(data,'assetgrid.sqlite')).mode&0o777,0o600);assert.equal((await s.request('/api/assets')).status,401);const html=await s.request('/');assert.equal(html.status,200);assert.match(html.body,/AssetGrid/);assert.match(html.headers.get('content-security-policy'),/frame-ancestors 'none'/);assert.equal((await s.request('/../server.mjs')).status,404);assert.equal((await s.request('/api/login','POST',{username:'rootadmin',password:'wrong'})).status,401)}finally{await s.app.close()}}finally{rmSync(data,{recursive:true,force:true})}
});
test('secure cookie and login CSRF origin checks',async()=>{let s;const data=dir();try{s=await start(data,true,true);const denied=await s.request('/api/login','POST',{username:'rootadmin',password},null,{origin:'https://evil.example'});assert.equal(denied.status,403);const admin=await s.login();assert.match(admin.header,/HttpOnly/);assert.match(admin.header,/Secure/);assert.match(admin.header,/SameSite=Strict/);assert.match(admin.header,/Max-Age=28800/);assert.equal((await s.request('/api/assets','POST',{tag:'A',label:'Device',category:'Laptop',team:'IT'},admin,{'x-csrf-token':'not-valid'})).status,403);assert.equal((await s.request('/api/assets','POST',{tag:'A',label:'Device',category:'Laptop',team:'IT'},admin,{origin:'https://evil.example'})).status,403);assert.equal((await s.request('/api/logout','POST',{},admin)).status,200);assert.equal((await s.request('/api/me','GET',undefined,admin)).status,401)}finally{await s?.app.close();rmSync(data,{recursive:true,force:true})}});
test('real HTTP: role isolation, inventory CRUD, assignment, checks, persistence, admin backup and restore',async()=>{
 const data=dir();let s;try{
 s=await start(data);let admin=await s.login();
 const createUser=async (username,role,team)=>{const x=await s.request('/api/users','POST',{username,password,role,team},admin);assert.equal(x.status,201);return x.body.id};
 const ma=await createUser('managera','manager','Team A');const mb=await createUser('managerb','manager','Team B');const ua=await createUser('staffaaa','staff','Team A');const ua2=await createUser('stafftwo','staff','Team A');const ub=await createUser('staffbbb','staff','Team B');
 let manager=await s.login('managera'),other=await s.login('managerb'),staff=await s.login('staffaaa'),staff2=await s.login('stafftwo'),staffB=await s.login('staffbbb');
 const add=async (actor,tag,team)=>{const x=await s.request('/api/assets','POST',{tag,label:'Sample '+tag,category:'Laptop',team},actor);assert.equal(x.status,201);return x.body.id};
 const id=await add(manager,'A-001','Team B');const id2=await add(other,'B-001','Team B');assert.ok(id2>id);
 assert.deepEqual((await s.request('/api/assets','GET',undefined,manager)).body.assets.map(a=>a.id),[id]);assert.deepEqual((await s.request('/api/assets','GET',undefined,staff)).body.assets,[]);
 assert.equal((await s.request('/api/users','GET',undefined,manager)).status,403);assert.equal((await s.request('/api/users','POST',{username:'baduser',password,role:'admin',team:'Team A'},staff)).status,403);
 assert.equal((await s.request('/api/assets/'+id2+'/checks','GET',undefined,manager)).status,404);assert.equal((await s.request('/api/assets/'+id+'/assign','POST',{userId:ub},manager)).status,400);
 assert.equal((await s.request('/api/assets/'+id+'/assign','POST',{userId:ua},manager)).status,200);
 assert.deepEqual((await s.request('/api/assets','GET',undefined,staff)).body.assets.map(a=>a.id),[id]);assert.equal((await s.request('/api/assets/'+id+'/checks','GET',undefined,staff2)).status,404);assert.equal((await s.request('/api/assets/'+id+'/checks','GET',undefined,staffB)).status,404);
 assert.equal((await s.request('/api/assets/'+id,'PATCH',{tag:'x',label:'x',category:'x',status:'assigned'},staff)).status,403);
 assert.equal((await s.request('/api/assets/'+id+'/checks','PUT',{item:'encryption',result:'pass'},staff)).status,200);
 assert.equal((await s.request('/api/assets/'+id+'/checks','PUT',{item:'forged',result:'pass'},staff)).status,400);
 assert.equal((await s.request('/api/assets/'+id+'/checks','GET',undefined,manager)).body.items.find(x=>x.item==='encryption').result,'pass');
 assert.equal((await s.request('/api/backups','POST',{},manager)).status,403);
 assert.equal((await s.request('/api/assets/'+id+'/return','POST',{},staff)).status,403);
 assert.equal((await s.request('/api/assets/'+id+'/return','POST',{},manager)).status,200);assert.equal((await s.request('/api/assets/'+id+'/checks','GET',undefined,staff)).status,404);assert.equal((await s.request('/api/assets/'+id+'/checks','PUT',{item:'encryption',result:'fail'},staff)).status,404);
 assert.equal((await s.request('/api/assets/'+id,'PATCH',{tag:'A-001',label:'Updated',category:'Laptop',status:'in_repair'},manager)).status,200);
 assert.equal((await s.request('/api/assets/'+id,'DELETE',undefined,manager)).status,403);
 const backup=await s.request('/api/backups','POST',{},admin);assert.equal(backup.status,201);const filename=join(data,'backups',backup.body.reference+'.json');assert.equal(statSync(filename).mode&0o777,0o600);assert.doesNotMatch(readFileSync(filename,'utf8'),/test-only-unique-password!/);
 const db=new DatabaseSync(join(data,'assetgrid.sqlite'),{readOnly:true});const rows=db.prepare('SELECT pass_hash FROM users').all();assert.ok(rows.every(x=>/^[a-f0-9]{32}:[a-f0-9]{128}$/.test(x.pass_hash)));assert.equal(new Set(rows.map(x=>x.pass_hash)).size,rows.length);assert.notEqual(db.prepare('SELECT token_hash FROM sessions LIMIT 1').get().token_hash,admin.cookie.split('=')[1]);db.close();
 await s.app.close();s=await start(data,false);assert.equal((await s.request('/api/me','GET',undefined,admin)).status,200);assert.equal((await s.request('/api/assets','GET',undefined,admin)).body.assets.find(a=>a.id===id).label,'Updated');
 assert.equal((await s.request('/api/assets/'+id,'DELETE',undefined,admin)).status,200);assert.equal((await s.request('/api/assets','GET',undefined,admin)).body.assets.length,1);
 assert.equal((await s.request('/api/restore','POST',{reference:'../../bad'},admin)).status,400);assert.equal((await s.request('/api/restore','POST',{reference:backup.body.reference},manager)).status,403);
 assert.equal((await s.request('/api/restore','POST',{reference:backup.body.reference},admin)).status,200);assert.equal((await s.request('/api/me','GET',undefined,admin)).status,401);assert.equal((await s.request('/api/me','GET',undefined,staff)).status,401);
 admin=await s.login();assert.equal((await s.request('/api/assets','GET',undefined,admin)).body.assets.length,2);assert.equal((await s.request('/api/assets/'+id+'/checks','GET',undefined,admin)).body.items.find(x=>x.item==='encryption').result,'pass');assert.ok((await s.request('/api/audit','GET',undefined,admin)).body.events.some(x=>x.event.includes('Backup restored')));
 }finally{await s?.app.close();rmSync(data,{recursive:true,force:true})}
});
test('login rate limit and invalid inputs do not reveal accounts',async()=>{const data=dir();let s;try{s=await start(data);for(let i=0;i<8;i++)assert.equal((await s.request('/api/login','POST',{username:'unknown',password:'wrong'})).status,401);assert.equal((await s.request('/api/login','POST',{username:'rootadmin',password})).status,429)}finally{await s?.app.close();rmSync(data,{recursive:true,force:true})}});
