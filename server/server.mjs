import {createServer} from 'node:http';
import {DatabaseSync} from 'node:sqlite';
import {randomBytes,scryptSync,timingSafeEqual,createHash,createHmac} from 'node:crypto';
import {mkdirSync,readFileSync,writeFileSync,realpathSync,chmodSync,existsSync,statSync} from 'node:fs';
import {resolve,join,dirname,relative,isAbsolute} from 'node:path';
import {fileURLToPath} from 'node:url';

const here=dirname(fileURLToPath(import.meta.url));
const repo=dirname(here);
const ROLES=['admin','manager','staff'];
const STATES=['in_stock','assigned','in_repair','retired'];
const CHECKS=['device_spec','accessories','os_patches','encryption','mdm','licenses','backup','network','physical_condition','handover'];
const RESULTS=['pending','pass','fail','na'];
const SESSION_MS=8*60*60*1000;
const token=()=>randomBytes(32).toString('base64url');
const hash=s=>createHash('sha256').update(s).digest('hex');
const equal=(a,b)=>{if(typeof a!=='string'||typeof b!=='string')return false;const x=Buffer.from(a),y=Buffer.from(b);return x.length===y.length&&timingSafeEqual(x,y)};
const csrf=raw=>createHmac('sha256',raw).update('assetgrid csrf v1').digest('base64url');
const error=(status,message)=>Object.assign(new Error(message),{status});
function need(ok,status,message){if(!ok)throw error(status,message)}
function str(v,max=120){need(typeof v==='string'&&v.trim()&&v.trim().length<=max,400,'Invalid or empty text');return v.trim()}
function username(v){need(typeof v==='string'&&/^[a-z0-9][a-z0-9_.-]{2,63}$/.test(v),400,'Username must be 3–64 lowercase letters, digits or ._-');return v}
function team(v){v=str(v,60);need(/^[A-Za-z0-9 _-]+$/.test(v),400,'Invalid team');return v}
function password(v){need(typeof v==='string'&&v.length>=14&&v.length<=128,400,'Password must be 14–128 characters');return v}
function makePassword(v){const salt=randomBytes(16).toString('hex');return salt+':'+scryptSync(v,salt,64).toString('hex')}
function matches(v,stored){if(typeof v!=='string'||v.length>128)return false;const [salt,digest]=stored.split(':');return equal(scryptSync(v,salt,64).toString('hex'),digest)}
function cookie(req){const m=(req.headers.cookie||'').match(/(?:^|;\s*)assetgrid_session=([A-Za-z0-9_-]{43})(?:;|$)/);return m?.[1]||''}
function cookies(raw,secure,maxAge=28800){return 'assetgrid_session='+raw+'; Path=/; HttpOnly; SameSite=Strict; Max-Age='+maxAge+(secure?'; Secure':'')}
function json(res,status,body,headers={}){res.writeHead(status,{'content-type':'application/json; charset=utf-8','cache-control':'no-store',...headers});res.end(JSON.stringify(body))}
async function body(req){need(/^application\/json(?:;|$)/i.test(req.headers['content-type']||''),415,'JSON required');let size=0,chunks=[];for await(const part of req){size+=part.length;need(size<=32768,413,'Request too large');chunks.push(part)}let value;try{value=JSON.parse(Buffer.concat(chunks).toString('utf8'))}catch{throw error(400,'Malformed JSON')}need(value&&typeof value==='object'&&!Array.isArray(value),400,'JSON object required');return value}
const SCHEMA=`
PRAGMA foreign_keys=ON;
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,username TEXT NOT NULL UNIQUE,pass_hash TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN('admin','manager','staff')),team TEXT NOT NULL,active INTEGER NOT NULL DEFAULT 1 CHECK(active IN(0,1)));
CREATE TABLE IF NOT EXISTS assets(id INTEGER PRIMARY KEY,tag TEXT NOT NULL UNIQUE,label TEXT NOT NULL,category TEXT NOT NULL,team TEXT NOT NULL,status TEXT NOT NULL CHECK(status IN('in_stock','assigned','in_repair','retired')),assigned_to INTEGER REFERENCES users(id),created_at TEXT NOT NULL, CHECK((status='assigned')=(assigned_to IS NOT NULL)));
CREATE TABLE IF NOT EXISTS checks(asset_id INTEGER NOT NULL REFERENCES assets(id) ON DELETE CASCADE,item TEXT NOT NULL,result TEXT NOT NULL CHECK(result IN('pending','pass','fail','na')),updated_by INTEGER NOT NULL REFERENCES users(id),updated_at TEXT NOT NULL,PRIMARY KEY(asset_id,item));
CREATE TABLE IF NOT EXISTS sessions(token_hash TEXT PRIMARY KEY,user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,actor_id INTEGER NOT NULL,actor TEXT NOT NULL,team TEXT NOT NULL,asset_id INTEGER,event TEXT NOT NULL,at TEXT NOT NULL);
`;
function tx(db,fn){db.exec('BEGIN IMMEDIATE');try{const result=fn();db.exec('COMMIT');return result}catch(e){db.exec('ROLLBACK');throw e}}
const userFields='id,username,role,team,active';
const now=()=>new Date().toISOString();
function inRepo(p){const rel=relative(repo,p);return rel===''||(!rel.startsWith('..')&&!isAbsolute(rel))}
export function createApp({dataDir,origin='http://127.0.0.1:8787',secureCookies=false,bootstrapUsername='',bootstrapPassword=''}={}){
 need(typeof dataDir==='string'&&dataDir.trim(),500,'Set an external data directory');
 const abs=resolve(dataDir);need(!inRepo(abs),500,'Data directory must be outside this repository');
 mkdirSync(abs,{recursive:true,mode:0o700});const disk=realpathSync(abs);need(!inRepo(disk),500,'Data directory must be outside this repository');chmodSync(disk,0o700);
 const path=join(disk,'assetgrid.sqlite');const db=new DatabaseSync(path);chmodSync(path,0o600);db.exec(SCHEMA);
 try{
 if(!db.prepare('SELECT id FROM users WHERE role=? AND active=1').get('admin')){
   need(bootstrapUsername&&bootstrapPassword,500,'Initialize an admin explicitly before starting');username(bootstrapUsername);password(bootstrapPassword);
   db.prepare('INSERT INTO users(username,pass_hash,role,team) VALUES(?,?,?,?)').run(bootstrapUsername,makePassword(bootstrapPassword),'admin','Administration');
 }
 }catch(e){db.close();throw e}
 const parsedOrigin=new URL(origin);need(['http:','https:'].includes(parsedOrigin.protocol)&&parsedOrigin.origin===origin,500,'Origin must be exact scheme/host/port');need(parsedOrigin.protocol==='https:'?secureCookies:true,500,'HTTPS requires Secure cookies');
 const dummy=makePassword(token()),attempts=new Map();
 function rate(req,name){const now=Date.now(),key=req.socket.remoteAddress||'unknown';for(const [k,v] of attempts)if(v.until<=now)attempts.delete(k);need(attempts.size<10000,429,'Too many attempts; wait one minute');for(const k of ['ip:'+key,'user:'+name]){const v=attempts.get(k)||{count:0,until:now+60_000};need(v.count<8,429,'Too many attempts; wait one minute');v.count++;attempts.set(k,v)}}
 function audit(actor,event,asset=null,assetTeam=actor.team){db.prepare('INSERT INTO audit(actor_id,actor,team,asset_id,event,at) VALUES(?,?,?,?,?,?)').run(actor.id,actor.username,assetTeam,asset,event,now())}
 function session(req){const raw=cookie(req);if(!raw)return null;const u=db.prepare('SELECT u.'+userFields.replaceAll(',',',u.')+' FROM sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires>? AND u.active=1').get(hash(raw),Date.now());return u?{user:u,raw}:null}
 function verifyFresh(req,actor,raw){const fresh=session(req);need(fresh&&fresh.raw===raw&&fresh.user.id===actor.id&&fresh.user.role===actor.role&&fresh.user.team===actor.team,401,'Session expired or revoked')}
 function access(actor,a){return actor.role==='admin'||(actor.role==='manager'&&actor.team===a.team)||(actor.role==='staff'&&a.assigned_to===actor.id)}
 function findAsset(actor,id,write=false){need(Number.isSafeInteger(id)&&id>0,404,'Asset not found');const a=db.prepare('SELECT * FROM assets WHERE id=?').get(id);need(a&&access(actor,a),404,'Asset not found');if(write)need(actor.role!=='staff',403,'Role cannot manage assets');return a}
 function admin(actor){need(actor.role==='admin',403,'Admin required')}
 function manager(actor){need(actor.role!=='staff',403,'Manager or admin required')}
 function assetRows(actor){if(actor.role==='admin')return db.prepare('SELECT * FROM assets ORDER BY id').all();if(actor.role==='manager')return db.prepare('SELECT * FROM assets WHERE team=? ORDER BY id').all(actor.team);return db.prepare('SELECT * FROM assets WHERE assigned_to=? ORDER BY id').all(actor.id)}
 const backupDir=join(disk,'backups');mkdirSync(backupDir,{recursive:true,mode:0o700});chmodSync(backupDir,0o700);
 function backup(actor){admin(actor);const id='backup-'+Date.now()+'-'+randomBytes(6).toString('hex');const snap=tx(db,()=>({format:'assetgrid-backup-v1',users:db.prepare('SELECT * FROM users').all(),assets:db.prepare('SELECT * FROM assets').all(),checks:db.prepare('SELECT * FROM checks').all(),audit:db.prepare('SELECT * FROM audit').all()}));writeFileSync(join(backupDir,id+'.json'),JSON.stringify(snap),{mode:0o600,flag:'wx'});audit(actor,'Backup created');return id}
 function restore(actor,id){admin(actor);need(typeof id==='string'&&/^backup-\d+-[a-f0-9]{12}$/.test(id),400,'Invalid backup reference');const f=join(backupDir,id+'.json');need(existsSync(f)&&statSync(f).size<=20_000_000,404,'Backup not found or too large');let snap;try{snap=JSON.parse(readFileSync(f,'utf8'))}catch{throw error(400,'Backup invalid')};need(snap.format==='assetgrid-backup-v1'&&['users','assets','checks','audit'].every(k=>Array.isArray(snap[k]))&&snap.users.some(u=>u.role==='admin'&&u.active===1),400,'Backup invalid');
 tx(db,()=>{db.exec('DELETE FROM sessions;DELETE FROM checks;DELETE FROM assets;DELETE FROM users;DELETE FROM audit;');
 for(const u of snap.users){need(typeof u.pass_hash==='string'&&/^[a-f0-9]{32}:[a-f0-9]{128}$/.test(u.pass_hash),400,'Backup invalid');username(u.username);team(u.team);db.prepare('INSERT INTO users(id,username,pass_hash,role,team,active) VALUES(?,?,?,?,?,?)').run(u.id,u.username,u.pass_hash,u.role,u.team,u.active)}
 for(const a of snap.assets)db.prepare('INSERT INTO assets(id,tag,label,category,team,status,assigned_to,created_at) VALUES(?,?,?,?,?,?,?,?)').run(a.id,a.tag,a.label,a.category,a.team,a.status,a.assigned_to,a.created_at);
 for(const c of snap.checks){need(CHECKS.includes(c.item),400,'Backup invalid');db.prepare('INSERT INTO checks(asset_id,item,result,updated_by,updated_at) VALUES(?,?,?,?,?)').run(c.asset_id,c.item,c.result,c.updated_by,c.updated_at)}
 for(const a of snap.audit)db.prepare('INSERT INTO audit(id,actor_id,actor,team,asset_id,event,at) VALUES(?,?,?,?,?,?,?)').run(a.id,a.actor_id,a.actor,a.team,a.asset_id,a.event,a.at);
 audit(actor,'Backup restored: '+id);
 });}
 const server=createServer(async(req,res)=>{
 res.setHeader('x-content-type-options','nosniff');res.setHeader('referrer-policy','no-referrer');res.setHeader('x-frame-options','DENY');res.setHeader('content-security-policy',"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'");if(secureCookies)res.setHeader('strict-transport-security','max-age=31536000');
 try{
 const url=new URL(req.url,origin),p=url.pathname,method=req.method;
 if(method==='GET'&&['/','/app.js','/style.css'].includes(p)){const file=p==='/'?'index.html':p.slice(1);res.writeHead(200,{'content-type':file.endsWith('.html')?'text/html; charset=utf-8':file.endsWith('.js')?'text/javascript; charset=utf-8':'text/css; charset=utf-8','cache-control':'no-store'});res.end(readFileSync(join(here,'public',file)));return}
 need(p.startsWith('/api/'),404,'Not found');
 if(method!=='GET')need(req.headers.origin===origin,403,'Origin mismatch');
 if(method==='POST'&&p==='/api/login'){const b=await body(req);const name=typeof b.username==='string'?b.username.slice(0,64):'';rate(req,name);const u=db.prepare('SELECT * FROM users WHERE username=?').get(name);need(matches(b.password,u?.pass_hash||dummy)&&u?.active===1,401,'Invalid sign-in');const raw=token();db.prepare('DELETE FROM sessions WHERE expires<=?').run(Date.now());const old=cookie(req);if(old)db.prepare('DELETE FROM sessions WHERE token_hash=?').run(hash(old));db.prepare('INSERT INTO sessions(token_hash,user_id,expires) VALUES(?,?,?)').run(hash(raw),u.id,Date.now()+SESSION_MS);audit(u,'Signed in');return json(res,200,{user:{id:u.id,username:u.username,role:u.role,team:u.team},csrf:csrf(raw)},{'set-cookie':cookies(raw,secureCookies)})}
 const current=session(req);need(current,401,'Sign in required');const {user:actor,raw}=current;
 if(method!=='GET')need(equal(req.headers['x-csrf-token'],csrf(raw)),403,'Invalid CSRF token');
 if(method==='GET'&&p==='/api/me')return json(res,200,{user:actor,csrf:csrf(raw)});
 if(method==='POST'&&p==='/api/logout'){db.prepare('DELETE FROM sessions WHERE token_hash=?').run(hash(raw));audit(actor,'Signed out');return json(res,200,{ok:true},{'set-cookie':cookies('',secureCookies,0)})}
 if(method==='GET'&&p==='/api/assets')return json(res,200,{assets:assetRows(actor)});
 if(method==='GET'&&p==='/api/users'){admin(actor);return json(res,200,{users:db.prepare('SELECT '+userFields+' FROM users ORDER BY username').all()})}
 if(method==='GET'&&p==='/api/team'){manager(actor);const rows=actor.role==='admin'?db.prepare('SELECT '+userFields+' FROM users WHERE role=? AND active=1').all('staff'):db.prepare('SELECT '+userFields+' FROM users WHERE role=? AND team=? AND active=1').all('staff',actor.team);return json(res,200,{users:rows})}
 if(method==='POST'&&p==='/api/users'){admin(actor);const b=await body(req);verifyFresh(req,actor,raw);username(b.username);password(b.password);need(ROLES.includes(b.role),400,'Invalid role');const t=team(b.team);const result=tx(db,()=>{const r=db.prepare('INSERT INTO users(username,pass_hash,role,team) VALUES(?,?,?,?)').run(b.username,makePassword(b.password),b.role,t);audit(actor,'User created: '+b.username);return r});return json(res,201,{id:Number(result.lastInsertRowid)})}
 if(method==='POST'&&p==='/api/assets'){manager(actor);const b=await body(req);verifyFresh(req,actor,raw);const t=actor.role==='admin'?team(b.team):actor.team;const result=tx(db,()=>{const r=db.prepare('INSERT INTO assets(tag,label,category,team,status,created_at) VALUES(?,?,?,?,?,?)').run(str(b.tag,64),str(b.label),str(b.category,60),t,'in_stock',now());audit(actor,'Asset created',Number(r.lastInsertRowid),t);return r});return json(res,201,{id:Number(result.lastInsertRowid)})}
 const match=p.match(/^\/api\/assets\/(\d+)(?:\/(assign|return|checks))?$/);
 if(match){const id=Number(match[1]),action=match[2];let a=findAsset(actor,id);
 if(method==='GET'&&action==='checks'){const found=db.prepare('SELECT item,result,updated_at FROM checks WHERE asset_id=?').all(id);return json(res,200,{items:CHECKS.map(item=>found.find(x=>x.item===item)||{item,result:'pending'})})}
 if(method==='PUT'&&action==='checks'){const b=await body(req);verifyFresh(req,actor,raw);a=findAsset(actor,id);need(CHECKS.includes(b.item)&&RESULTS.includes(b.result),400,'Invalid checklist selection');need(a.status!=='retired',409,'Retired asset cannot be reviewed');tx(db,()=>{db.prepare('INSERT INTO checks(asset_id,item,result,updated_by,updated_at) VALUES(?,?,?,?,?) ON CONFLICT(asset_id,item) DO UPDATE SET result=excluded.result,updated_by=excluded.updated_by,updated_at=excluded.updated_at').run(id,b.item,b.result,actor.id,now());audit(actor,'Checklist '+b.item+': '+b.result,id,a.team)});return json(res,200,{ok:true})}
 if(method==='PATCH'&&!action){findAsset(actor,id,true);const b=await body(req);verifyFresh(req,actor,raw);a=findAsset(actor,id,true);need(['in_stock','in_repair','retired'].includes(b.status)||b.status===a.status,400,'Invalid asset status');need(!a.assigned_to||b.status==='assigned',409,'Return assigned asset before changing status');need(a.status!=='retired'||b.status==='retired',409,'Retired asset cannot be reactivated');tx(db,()=>{db.prepare('UPDATE assets SET tag=?,label=?,category=?,status=? WHERE id=?').run(str(b.tag,64),str(b.label),str(b.category,60),b.status,id);audit(actor,'Asset details updated',id,a.team)});return json(res,200,{ok:true})}
 if(method==='POST'&&action==='assign'){findAsset(actor,id,true);const b=await body(req);verifyFresh(req,actor,raw);a=findAsset(actor,id,true);need(a.status==='in_stock',409,'Asset is not in stock');need(Number.isSafeInteger(b.userId),400,'Invalid recipient');const u=db.prepare('SELECT id,team,role,active FROM users WHERE id=?').get(b.userId);need(u?.role==='staff'&&u.active===1&&u.team===a.team,400,'Recipient must be active staff in the asset team');tx(db,()=>{db.prepare('UPDATE assets SET status=?,assigned_to=? WHERE id=?').run('assigned',u.id,id);audit(actor,'Asset assigned',id,a.team)});return json(res,200,{ok:true})}
 if(method==='POST'&&action==='return'){findAsset(actor,id,true);need(a.status==='assigned',409,'Asset is not assigned');tx(db,()=>{db.prepare('UPDATE assets SET status=?,assigned_to=NULL WHERE id=?').run('in_stock',id);audit(actor,'Asset returned',id,a.team)});return json(res,200,{ok:true})}
 if(method==='DELETE'&&!action){admin(actor);need(!a.assigned_to,409,'Return asset before deleting');tx(db,()=>{db.prepare('DELETE FROM assets WHERE id=?').run(id);audit(actor,'Asset deleted',id,a.team)});return json(res,200,{ok:true})}
 }
 if(method==='GET'&&p==='/api/audit'){const rows=actor.role==='admin'?db.prepare('SELECT * FROM audit ORDER BY id DESC LIMIT 250').all():actor.role==='manager'?db.prepare('SELECT * FROM audit WHERE team=? ORDER BY id DESC LIMIT 250').all(actor.team):db.prepare('SELECT * FROM audit WHERE actor_id=? ORDER BY id DESC LIMIT 250').all(actor.id);return json(res,200,{events:rows})}
 if(method==='POST'&&p==='/api/backups'){return json(res,201,{reference:backup(actor)})}
 if(method==='POST'&&p==='/api/restore'){admin(actor);const b=await body(req);verifyFresh(req,actor,raw);restore(actor,b.reference);return json(res,200,{ok:true,signInAgain:true},{'set-cookie':cookies('',secureCookies,0)})}
 throw error(404,'Not found');
 }catch(e){const status=e.status||(/UNIQUE constraint failed/.test(e.message)?409:500);json(res,status,{error:status===500?'Unexpected server error':status===409&&!e.status?'Record already exists':e.message})}
 });
 return {server,close:async()=>{await new Promise(r=>server.close(r));db.close()}};
}

if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)){
 const host=process.env.ASSETGRID_HOST||'127.0.0.1',port=Number(process.env.ASSETGRID_PORT||8787),origin=process.env.ASSETGRID_ORIGIN||'http://127.0.0.1:'+port,secure=process.env.ASSETGRID_SECURE_COOKIE==='1';
 if(!['127.0.0.1','::1','localhost'].includes(host)&&!secure)throw Error('Non-loopback bind requires HTTPS deployment and Secure cookies');
 const app=createApp({dataDir:process.env.ASSETGRID_DATA_DIR,origin,secureCookies:secure,bootstrapUsername:process.env.ASSETGRID_ADMIN_USERNAME,bootstrapPassword:process.env.ASSETGRID_ADMIN_PASSWORD});delete process.env.ASSETGRID_ADMIN_PASSWORD;
 app.server.listen(port,host,()=>console.log('AssetGrid server listening on '+host+':'+port));
 for(const signal of ['SIGINT','SIGTERM'])process.once(signal,async()=>{await app.close();process.exit(0)});
}
