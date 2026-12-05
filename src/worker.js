
const PRICES={A1:10000,A2:15000,A3:19900,A4:23900,K1:11000,K2:22000};
const encoder=new TextEncoder();
const j=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json;charset=utf-8","cache-control":"no-store","x-content-type-options":"nosniff"}});
const monthOk=s=>typeof s==='string'&&/^20\d\d-(0[1-9]|1[0-2])$/.test(s);
const nameOf=s=>String(s??'').trim();
const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
async function sign(secret,value){const key=await crypto.subtle.importKey('raw',encoder.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);return b64(await crypto.subtle.sign('HMAC',key,encoder.encode(value)));}
function same(a,b){a=String(a||'');b=String(b||'');let mismatch=a.length^b.length;for(let i=0;i<Math.max(a.length,b.length);i++)mismatch|=(a.charCodeAt(i)||0)^(b.charCodeAt(i)||0);return mismatch===0;}
async function loggedIn(req,env){const cookie=req.headers.get('cookie')||'';const token=cookie.split(';').map(s=>s.trim()).find(s=>s.startsWith('inspire_session='))?.slice(16);if(!token)return false;const [expires,signature,rest]=token.split('.');if(rest||!/^\d+$/.test(expires)||Number(expires)<Date.now())return false;return same(signature,await sign(env.SESSION_SECRET,'admin:'+expires));}
function session(value,age){return `inspire_session=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${age}`;}
async function body(req){try{return await req.json()}catch{return null}}
const hasPlan=p=>Object.prototype.hasOwnProperty.call(PRICES,p);
const valDate=s=>typeof s==='string'&&/^20\d\d-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/.test(s)&&!Number.isNaN(Date.parse(s+'T12:00:00Z'))&&new Date(s+'T12:00:00Z').toISOString().slice(0,10)===s;
const payment=n=>typeof n==='number'&&Number.isFinite(n)&&n>=0&&n<=100000;
async function students(env,month){
 const {results}=await env.DB.prepare("SELECT s.*,COALESCE(m.included,1) included,COALESCE(m.paid_cents,0) paid_cents FROM students s LEFT JOIN monthly_records m ON m.student_id=s.id AND m.month=? ORDER BY s.name").bind(month).all();
 return results.map(s=>({id:s.id,name:s.name,plan:s.plan,coach:!!s.coach,active:!!s.active||!!(s.archived_at&&month<s.archived_at.slice(0,7)),archived:!!s.archived_at,included:!!s.included,paid:s.paid_cents/100}));
}
// Inicialização idempotente do D1. Não exige acesso manual ao Console Cloudflare.
let schemaReady;
async function ensureSchema(db){
 if(!schemaReady){
  schemaReady=(async()=>{
   await db.batch([
    db.prepare("CREATE TABLE IF NOT EXISTS students(id TEXT PRIMARY KEY,name TEXT NOT NULL,plan TEXT NOT NULL CHECK(plan IN ('A1','A2','A3','A4','K1','K2')),coach INTEGER NOT NULL DEFAULT 0,active INTEGER NOT NULL DEFAULT 1,created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,archived_at TEXT)"),
    db.prepare("CREATE TABLE IF NOT EXISTS monthly_records(student_id TEXT NOT NULL REFERENCES students(id),month TEXT NOT NULL,included INTEGER NOT NULL DEFAULT 1,paid_cents INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(student_id,month))"),
    db.prepare("CREATE TABLE IF NOT EXISTS stage_entries(id TEXT PRIMARY KEY,date TEXT NOT NULL,kind TEXT NOT NULL CHECK(kind IN ('presenca','extra','falta','reposicao')),grp TEXT NOT NULL,start_time TEXT NOT NULL,end_time TEXT NOT NULL,note TEXT NOT NULL DEFAULT '')"),
    db.prepare("CREATE TABLE IF NOT EXISTS settings(key TEXT PRIMARY KEY,value TEXT NOT NULL)"),
    db.prepare("INSERT OR IGNORE INTO settings(key,value) VALUES('internship_cents','40000')"),
    db.prepare("CREATE INDEX IF NOT EXISTS idx_stage_date ON stage_entries(date)"),
    db.prepare("CREATE INDEX IF NOT EXISTS idx_month_records_month ON monthly_records(month)")
   ]);
  })().catch(error=>{schemaReady=null;throw error});
 }
 await schemaReady;
}
async function api(req,env){
 const u=new URL(req.url),p=u.pathname,m=req.method;
 if(p==='/api/health'&&m==='GET')return j({app:'inspire-cross-gestao',version:'2026-12-05-d1-fixed',databaseBinding:!!env.DB,automaticDatabaseSetup:true,adminEmailPresent:!!env.ADMIN_EMAIL,adminPasswordPresent:!!env.ADMIN_PASSWORD,sessionSecretPresent:!!env.SESSION_SECRET,sessionSecretLengthValid:!!(env.SESSION_SECRET&&env.SESSION_SECRET.length>=32),loginConfigured:!!(env.ADMIN_EMAIL&&env.ADMIN_PASSWORD&&env.SESSION_SECRET&&env.SESSION_SECRET.length>=32)});
 const missing=[!env.DB?'DB':null,!env.ADMIN_EMAIL?'ADMIN_EMAIL':null,!env.ADMIN_PASSWORD?'ADMIN_PASSWORD':null,(!env.SESSION_SECRET||env.SESSION_SECRET.length<32)?'SESSION_SECRET':null].filter(Boolean);
 if(missing.length)return j({error:'Falta configurar na Cloudflare: '+missing.join(', ')+'.'},503);
 await ensureSchema(env.DB);
 if(m!=='GET'&&req.headers.get('origin')&&req.headers.get('origin')!==u.origin)return j({error:'Origem não autorizada'},403);
 if(p==='/api/login'&&m==='POST'){
  const b=await body(req);
  if(!b||!same(nameOf(b.email).toLowerCase(),env.ADMIN_EMAIL.trim().toLowerCase())||!same(b.password,env.ADMIN_PASSWORD))return j({error:'Credenciais inválidas'},401);
  const expiry=String(Date.now()+12*3600*1000),sig=await sign(env.SESSION_SECRET,'admin:'+expiry);
  const response=j({ok:true});response.headers.set('set-cookie',session(expiry+'.'+sig,43200));return response;
 }
 if(!await loggedIn(req,env))return j({error:'Faça login'},401);
 if(p==='/api/me')return j({role:'owner'});
 if(p==='/api/logout'&&m==='POST'){const response=j({ok:true});response.headers.set('set-cookie',session('',0));return response;}
 if(p==='/api/state'&&m==='GET'){
  const month=u.searchParams.get('month')||new Date().toISOString().slice(0,7);
  if(!monthOk(month))return j({error:'Mês inválido'},400);
  const list=await students(env,month),setting=await env.DB.prepare("SELECT value FROM settings WHERE key='internship_cents'").first();
  const stage=(await env.DB.prepare("SELECT id,date,kind,grp,start_time,end_time,note FROM stage_entries WHERE substr(date,1,7)=? ORDER BY date,start_time").bind(month).all()).results;
  return j({month,students:list,internship:Number(setting?.value||40000)/100,stage:stage.map(s=>({id:s.id,date:s.date,kind:s.kind,group:s.grp,start:s.start_time,end:s.end_time,note:s.note}))});
 }
 if(p==='/api/students'&&m==='POST'){
  const b=await body(req);
  if(!b||!nameOf(b.name)||nameOf(b.name).length>180||!hasPlan(b.plan))return j({error:'Aluno ou plano inválido'},400);
  const id=crypto.randomUUID();await env.DB.prepare("INSERT INTO students(id,name,plan,coach,active) VALUES(?,?,?,?,1)").bind(id,nameOf(b.name),b.plan,b.coach&&b.plan[0]==='K'?1:0).run();return j({id},201);
 }
 const pathStudent=p.match(/^\/api\/students\/([a-zA-Z0-9-]+)(?:\/(restore))?$/);
 if(pathStudent){
  const id=pathStudent[1],existing=await env.DB.prepare('SELECT id FROM students WHERE id=?').bind(id).first();
  if(!existing)return j({error:'Aluno não encontrado'},404);
  if(pathStudent[2]==='restore'&&m==='POST'){await env.DB.prepare('UPDATE students SET active=1,archived_at=NULL WHERE id=?').bind(id).run();return j({ok:true});}
  if(m==='DELETE'){await env.DB.prepare('UPDATE students SET active=0,archived_at=? WHERE id=?').bind(new Date().toISOString(),id).run();return j({ok:true,archived:true});}
  if(m==='PUT'){
   const b=await body(req);
   if(!b||!nameOf(b.name)||nameOf(b.name).length>180||!hasPlan(b.plan)||typeof b.active!=='boolean'||typeof b.included!=='boolean'||!monthOk(b.month)||!payment(b.paid))return j({error:'Dados inválidos'},400);
   const change=[
    env.DB.prepare('UPDATE students SET name=?,plan=?,coach=?,active=? WHERE id=?').bind(nameOf(b.name),b.plan,b.coach&&b.plan[0]==='K'?1:0,b.active?1:0,id),
    env.DB.prepare('INSERT INTO monthly_records(student_id,month,included,paid_cents) VALUES(?,?,?,?) ON CONFLICT(student_id,month) DO UPDATE SET included=excluded.included,paid_cents=excluded.paid_cents').bind(id,b.month,b.included?1:0,Math.round(b.paid*100))
   ];await env.DB.batch(change);return j({ok:true});
  }
 }
 if(p==='/api/internship'&&m==='PUT'){
  const b=await body(req);if(!payment(b?.amount))return j({error:'Valor inválido'},400);
  await env.DB.prepare("INSERT INTO settings(key,value) VALUES('internship_cents',?) ON CONFLICT(key) DO UPDATE SET value=excluded.value").bind(String(Math.round(b.amount*100))).run();return j({ok:true});
 }
 if(p==='/api/stage'&&m==='POST'){
  const b=await body(req),time=/^([01]\d|2[0-3]):[0-5]\d$/;
  if(!b||!valDate(b.date)||!['presenca','extra','falta','reposicao'].includes(b.kind)||!nameOf(b.group)||nameOf(b.group).length>100||!time.test(b.start)||!time.test(b.end)||b.start>=b.end||String(b.note||'').length>500)return j({error:'Registro inválido'},400);
  const id=crypto.randomUUID();await env.DB.prepare('INSERT INTO stage_entries(id,date,kind,grp,start_time,end_time,note) VALUES(?,?,?,?,?,?,?)').bind(id,b.date,b.kind,nameOf(b.group),b.start,b.end,String(b.note||'')).run();return j({id},201);
 }
 const stageId=p.match(/^\/api\/stage\/([a-zA-Z0-9-]+)$/);
 if(stageId&&m==='DELETE'){await env.DB.prepare('DELETE FROM stage_entries WHERE id=?').bind(stageId[1]).run();return j({ok:true});}
 if(p==='/api/import'&&m==='POST'){
  const b=await body(req);
  if(!b||!Array.isArray(b.students)||b.students.length>500||!monthOk(b.month))return j({error:'Importação inválida'},400);
  const statements=[];for(let i=0;i<b.students.length;i++){const s=b.students[i];if(!s||!nameOf(s.name)||nameOf(s.name).length>180||!hasPlan(s.plan)||typeof s.active!=='boolean'||!payment(s.paid))return j({error:'Linha inválida: '+(i+1)},400);
   const id=crypto.randomUUID();statements.push(env.DB.prepare('INSERT INTO students(id,name,plan,coach,active) VALUES(?,?,?,?,?)').bind(id,nameOf(s.name),s.plan,s.coach&&s.plan[0]==='K'?1:0,s.active?1:0));
   statements.push(env.DB.prepare('INSERT INTO monthly_records(student_id,month,included,paid_cents) VALUES(?,?,?,?)').bind(id,b.month,s.included===false?0:1,Math.round(s.paid*100)));
  }
  if(statements.length)await env.DB.batch(statements);
  return j({imported:b.students.length});
 }
 return j({error:'Rota não encontrada'},404);
}
export default {async fetch(req,env){try{if(new URL(req.url).pathname.startsWith('/api/'))return await api(req,env);return env.ASSETS.fetch(req);}catch(e){console.error('Erro no servidor',e);return j({error:'Erro interno. Operação não confirmada.'},500);}}};
