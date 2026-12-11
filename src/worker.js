
const PRICES={A1:10000,A2:15000,A3:19900,A4:23900,K1:11000,K2:22000};
const encoder=new TextEncoder();
const j=(data,status=200)=>new Response(JSON.stringify(data),{status,headers:{"content-type":"application/json;charset=utf-8","cache-control":"no-store","x-content-type-options":"nosniff"}});
const monthOk=s=>typeof s==='string'&&/^20\d\d-(0[1-9]|1[0-2])$/.test(s);
const receivingMonth=month=>{const [year,m]=month.split('-').map(Number);return (m===12?year+1:year)+'-'+String(m===12?1:m+1).padStart(2,'0')};
const dueDate=month=>receivingMonth(month)+'-10';
const nameOf=s=>String(s??'').trim();
const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
async function sign(secret,value){const key=await crypto.subtle.importKey('raw',encoder.encode(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);return b64(await crypto.subtle.sign('HMAC',key,encoder.encode(value)));}
function same(a,b){a=String(a||'');b=String(b||'');let mismatch=a.length^b.length;for(let i=0;i<Math.max(a.length,b.length);i++)mismatch|=(a.charCodeAt(i)||0)^(b.charCodeAt(i)||0);return mismatch===0;}
async function roleOf(req,env){
 const cookie=req.headers.get('cookie')||'',token=cookie.split(';').map(s=>s.trim()).find(s=>s.startsWith('inspire_session='))?.slice(16);
 if(!token)return null;const [role,expires,signature,extra]=token.split('.');
 if(extra||!['admin','staff'].includes(role)||!/^\d+$/.test(expires)||Number(expires)<Date.now())return null;
 if(role==='staff'){
  const account=await env.DB.prepare("SELECT password_hash,enabled FROM staff_accounts WHERE username='carlinhos'").first();
  if(!account?.enabled)return null;
  return same(signature,await sign(env.SESSION_SECRET,role+':'+expires+':'+account.password_hash))?'staff':null;
 }
 return same(signature,await sign(env.SESSION_SECRET,role+':'+expires))?'admin':null;
}
// Workers production limita PBKDF2 a 100.000 iteracoes. 120.000 causava erro 500 ao criar acesso.
async function hashStaff(password,salt){
 const key=await crypto.subtle.importKey('raw',encoder.encode(password),'PBKDF2',false,['deriveBits']);
 const hash=await crypto.subtle.deriveBits({name:'PBKDF2',salt:encoder.encode(salt),iterations:100000,hash:'SHA-256'},key,256);
 return b64(hash);
}
function session(value,age){return `inspire_session=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${age}`;}
async function body(req){try{return await req.json()}catch{return null}}
const hasPlan=p=>Object.prototype.hasOwnProperty.call(PRICES,p);
const valDate=s=>typeof s==='string'&&/^20\d\d-(0[1-9]|1[0-2])-(0[1-9]|[12]\d|3[01])$/.test(s)&&!Number.isNaN(Date.parse(s+'T12:00:00Z'))&&new Date(s+'T12:00:00Z').toISOString().slice(0,10)===s;
const payment=n=>typeof n==='number'&&Number.isFinite(n)&&n>=0&&n<=100000;
const norm=s=>nameOf(s).normalize('NFD').replace(/[\u0300-\u036f]/g,'').toLowerCase().replace(/\s+/g,' ');
async function students(env,month){
 const {results}=await env.DB.prepare("SELECT s.*,COALESCE(m.included,1) included,COALESCE(m.paid_cents,0) paid_cents,COALESCE(m.discount_cents,0) discount_cents,COALESCE(m.plan_price_cents,0) plan_price_cents,m.plan_code month_plan,m.coach_code month_coach,CASE WHEN m.student_id IS NULL THEN 0 ELSE 1 END has_month_record FROM students s LEFT JOIN monthly_records m ON m.student_id=s.id AND m.month=? ORDER BY s.name").bind(month).all();
 return results.map(s=>({id:s.id,name:s.name,plan:s.month_plan||s.plan,coach:(s.month_coach?s.month_coach==='carlinhos':!!s.coach),active:!!s.active||!!(s.archived_at&&month<s.archived_at.slice(0,7)),archived:!!s.archived_at,included:!!s.has_month_record&&!!s.included,hasMonthRecord:!!s.has_month_record,paid:s.paid_cents/100,discount:s.discount_cents/100,price:s.plan_price_cents>0?s.plan_price_cents/100:PRICES[s.month_plan||s.plan]/100}));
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
   const columns=(await db.prepare("PRAGMA table_info(monthly_records)").all()).results.map(x=>x.name);
   if(!columns.includes('discount_cents'))await db.prepare("ALTER TABLE monthly_records ADD COLUMN discount_cents INTEGER NOT NULL DEFAULT 0").run();
   if(!columns.includes('plan_price_cents'))await db.prepare("ALTER TABLE monthly_records ADD COLUMN plan_price_cents INTEGER NOT NULL DEFAULT 0").run();
   if(!columns.includes('plan_code'))await db.prepare("ALTER TABLE monthly_records ADD COLUMN plan_code TEXT").run();
   if(!columns.includes('coach_code'))await db.prepare("ALTER TABLE monthly_records ADD COLUMN coach_code TEXT").run();
   // Fixar o vínculo anterior por competência antes de permitir mudanças de professor.
   // Não retroagir vínculo de dezembro a fechamentos históricos.
   const coachHistoryFrozen=await db.prepare("SELECT value FROM settings WHERE key='coach_history_frozen_v1'").first();
   if(!coachHistoryFrozen){
    await db.batch([
     db.prepare("UPDATE monthly_records SET coach_code=CASE WHEN (SELECT coach FROM students WHERE students.id=monthly_records.student_id)=1 THEN 'carlinhos' ELSE 'lucas' END WHERE month<'2026-12' AND coach_code IS NULL"),
     db.prepare("INSERT OR IGNORE INTO settings(key,value) VALUES('coach_history_frozen_v1','pre_dezembro_snapshot')")
    ]);
   }

   await db.prepare("CREATE TABLE IF NOT EXISTS staff_invites(username TEXT PRIMARY KEY,code_hash TEXT NOT NULL,expires_at INTEGER NOT NULL)").run();
   await db.prepare("CREATE TABLE IF NOT EXISTS staff_accounts(username TEXT PRIMARY KEY,salt TEXT NOT NULL,password_hash TEXT NOT NULL,enabled INTEGER NOT NULL DEFAULT 1,updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run();
   // Lista operacional do Carlinhos separada de cobrança: ações do professor são visíveis na conferência do administrador.
   await db.prepare("CREATE TABLE IF NOT EXISTS coach_roster(student_id TEXT NOT NULL REFERENCES students(id),month TEXT NOT NULL,coach TEXT NOT NULL CHECK(coach='carlinhos'),status TEXT NOT NULL CHECK(status IN ('active','removed')),updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,PRIMARY KEY(student_id,month,coach))").run();
   await db.prepare("CREATE INDEX IF NOT EXISTS idx_coach_roster_month ON coach_roster(month,coach,status)").run();
   const stageCols=(await db.prepare("PRAGMA table_info(stage_entries)").all()).results.map(x=>x.name);
   if(!stageCols.includes('actor'))await db.prepare("ALTER TABLE stage_entries ADD COLUMN actor TEXT NOT NULL DEFAULT 'admin'").run();
   await db.prepare("CREATE TABLE IF NOT EXISTS monthly_closures(month TEXT PRIMARY KEY,student_count INTEGER NOT NULL,gross_cents INTEGER NOT NULL,received_cents INTEGER,maraci_cents INTEGER NOT NULL,carlinhos_cents INTEGER NOT NULL,internship_cents INTEGER NOT NULL,extras_cents INTEGER,notes TEXT NOT NULL DEFAULT '',status TEXT NOT NULL DEFAULT 'referencia',updated_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)").run();
   await db.prepare("INSERT OR IGNORE INTO monthly_closures(month,student_count,gross_cents,received_cents,maraci_cents,carlinhos_cents,internship_cents,extras_cents,notes,status) VALUES('2026-11',47,687100,NULL,206130,42900,40000,NULL,'Referência projetada de novembro: 49 cadastros; duas Fran excluídas do faturamento. Pagamentos e extras não confirmados.','referencia')").run();

   await db.prepare("CREATE TABLE IF NOT EXISTS closure_sources(month TEXT NOT NULL,source_key TEXT NOT NULL,student_count INTEGER,gross_cents INTEGER,maraci_cents INTEGER,lucas_70_cents INTEGER,received_cents INTEGER,carlinhos_cents INTEGER,internship_cents INTEGER,other_cents INTEGER,notes TEXT NOT NULL,PRIMARY KEY(month,source_key))").run();
   const history=[
    ['2026-06',28,485900,145770,340130,'Estimativa histórica: 28 adultos (17 2x; 8 3x; 3 4x). Lista nominal e repasses adicionais não confirmados.'],
    ['2026-07',22,395900,118770,277130,'Estimativa histórica: 22 adultos (11 2x; 8 3x; 3 4x). Seis alunos a menos que junho. Repasses adicionais não confirmados.'],
    ['2026-08',21,380000,114000,266000,'Estimativa histórica aproximada: 21 adultos. Frequências individuais e repasses adicionais não confirmados.'],
    ['2026-09',35,532900,159870,373030,'Estimativa histórica: 26 adultos e 9 Kids; repasse Kids excepcional de R$ 990 e estágio R$ 400 informados como pagos. Fechamento enviado em outubro diverge R$ 54 no componente Kids: R$ 639 informado vs R$ 693 calculado. Total pessoal informado R$ 2.155,70, não conciliado com projeção.'],
    ['2026-10',null,778100,233430,544670,'Último fechamento atualizado informado: R$ 7.781 bruto, R$ 2.334,30 Maraci, R$ 5.446,70 Lucas antes do Carlinhos. Carlinhos total R$ 830 (Kids R$ 330, estágio R$ 400, outros R$ 100 não discriminados). Quantidade final não confirmada.']
   ];
   for(const [month,count,gross,maraci,lucas,notes] of history){
    await db.prepare("INSERT OR IGNORE INTO closure_sources(month,source_key,student_count,gross_cents,maraci_cents,lucas_70_cents,notes) VALUES(?,'consolidado_2026',?,?,?,?,?)").bind(month,count,gross,maraci,lucas,notes).run();
    await db.prepare("INSERT OR IGNORE INTO monthly_closures(month,student_count,gross_cents,received_cents,maraci_cents,carlinhos_cents,internship_cents,extras_cents,notes,status) VALUES(?,?,?,NULL,?,0,0,NULL,?,'referencia')").bind(month,count??0,gross,maraci,notes).run();
   }
   await db.prepare("INSERT OR IGNORE INTO closure_sources(month,source_key,student_count,gross_cents,maraci_cents,lucas_70_cents,carlinhos_cents,internship_cents,notes) VALUES('2026-11','projecao_25_11',48,707000,212100,494900,42900,NULL,'Projeção de 25/11: 32 Adultos + 16 Kids. Repasse ao Carlinhos de R$ 429; resultado informado R$ 4.520 antes de estágio e extras. Superada por correção posterior do fechamento com exclusão de dois alunos.')").run();
   await db.prepare("INSERT OR IGNORE INTO closure_sources(month,source_key,student_count,gross_cents,maraci_cents,lucas_70_cents,carlinhos_cents,internship_cents,notes) VALUES('2026-11','correcao_posterior',47,687100,206130,480970,42900,40000,'Correção posterior a 25/11: dois cadastros excluídos só da competência de novembro. Valores projetados; estágio e aulas extras pendentes de conferência.')").run();
   // Preserve edits: update only untouched reference rows created by the migration.
   await db.prepare("UPDATE monthly_closures SET carlinhos_cents=99000,internship_cents=40000 WHERE month='2026-09' AND status='referencia' AND carlinhos_cents=0 AND internship_cents=0").run();
   await db.prepare("UPDATE monthly_closures SET carlinhos_cents=43000,internship_cents=40000 WHERE month='2026-10' AND status='referencia' AND carlinhos_cents=0 AND internship_cents=0").run();

   // Diário de novembro recuperado da base de código do AppDeploy.
   // Importa uma única vez; edições e exclusões posteriores não são revertidas.
   const stageImportDone=await db.prepare("SELECT value FROM settings WHERE key='legacy_stage_nov_2026_v1'").first();
   if(!stageImportDone){
    const regularDays=['03','05','10','12','17','24','26'];
    const legacy=[];
    for(const d of regularDays){
     legacy.push({id:'legacy-2026-11-'+d+'-1815',date:'2026-11-'+d,kind:'presenca',grp:'Apoio ao treino — 18h15',start:'18:15',end:'19:15',note:'Diário inicial recuperado do aplicativo anterior; participação informada pelo responsável, sujeita a conferência.'});
     legacy.push({id:'legacy-2026-11-'+d+'-1915',date:'2026-11-'+d,kind:'presenca',grp:'Cross Kids — 19h15',start:'19:15',end:'20:15',note:'Diário inicial recuperado do aplicativo anterior; participação informada pelo responsável, sujeita a conferência.'});
    }
    legacy.push(
     {id:'legacy-2026-11-19-falta',date:'2026-11-19',kind:'falta',grp:'Apoio 18h15 e Kids 19h15 — duas turmas',start:'',end:'',note:'Ausência em duas turmas informada no aplicativo anterior; reposição realizada em 23/11.'},
     {id:'legacy-2026-11-23-1815',date:'2026-11-23',kind:'reposicao',grp:'Apoio ao treino — reposição',start:'18:15',end:'19:15',note:'Reposição da ausência de 19/11; horário do diário anterior.'},
     {id:'legacy-2026-11-23-1915',date:'2026-11-23',kind:'reposicao',grp:'Cross Kids — reposição',start:'19:15',end:'20:15',note:'Reposição da ausência de 19/11; horário do diário anterior.'},
     {id:'legacy-2026-11-13-extra',date:'2026-11-13',kind:'extra',grp:'Aula extra de sexta',start:'19:00',end:'20:00',note:'Aula extra confirmada no diário anterior; verificar pagamento.'},
     {id:'legacy-2026-11-27-extra',date:'2026-11-27',kind:'extra',grp:'Aula extra de sexta',start:'19:00',end:'20:00',note:'Uma única aula extra confirmada no diário anterior; verificar pagamento.'}
    );
    const existingNovember=(await db.prepare("SELECT date,kind,start_time,actor FROM stage_entries WHERE substr(date,1,7)='2026-11'").all()).results;
    const keys=new Set(existingNovember.map(s=>s.date+'|'+s.kind+'|'+s.start_time));
    const inserts=[];
    for(const s of legacy){
     const key=s.date+'|'+s.kind+'|'+s.start;
     if(keys.has(key))continue;
     keys.add(key);
     inserts.push(db.prepare("INSERT OR IGNORE INTO stage_entries(id,date,kind,grp,start_time,end_time,note,actor) VALUES(?,?,?,?,?,?,?,'carlinhos')").bind(s.id,s.date,s.kind,s.grp,s.start,s.end,s.note));
    }
    inserts.push(db.prepare("INSERT OR IGNORE INTO settings(key,value) VALUES('legacy_stage_nov_2026_v1','imported_from_appdeploy_source')"));
    await db.batch(inserts);
   }

   // Dezembro/2026: continuidade confirmada dos alunos ativos; não reabrir matrículas arquivadas.
   // Uma migração idempotente evita alterar a lista novamente nos acessos seguintes.
   await db.prepare("CREATE TABLE IF NOT EXISTS pending_enrollments(month TEXT NOT NULL,name TEXT NOT NULL,notes TEXT NOT NULL DEFAULT '',PRIMARY KEY(month,name))").run();
   const carried=await db.prepare("SELECT value FROM settings WHERE key='dec_2026_same_students_plus_tarcisio_v1'").first();
   if(!carried){
    const active=(await db.prepare("SELECT id,plan FROM students WHERE active=1 AND archived_at IS NULL").all()).results;
    const operations=active.map(s=>db.prepare("INSERT INTO monthly_records(student_id,month,included,paid_cents,discount_cents,plan_price_cents) VALUES(?,'2026-12',1,0,0,?) ON CONFLICT(student_id,month) DO NOTHING").bind(s.id,PRICES[s.plan]));
    const tarcisioAlready=(await db.prepare("SELECT id FROM students WHERE lower(name) LIKE '%tarc%sio%' OR lower(name) LIKE '%tarcisio%' LIMIT 1").first());
    if(!tarcisioAlready)operations.push(db.prepare("INSERT OR IGNORE INTO pending_enrollments(month,name,notes) VALUES('2026-12','Tarcísio','Entrada informada; confirmar frequência/plano antes de incluir no valor a receber.')"));
    operations.push(db.prepare("INSERT OR IGNORE INTO settings(key,value) VALUES('dec_2026_same_students_plus_tarcisio_v1','carried_active_and_pending_plan')"));
    await db.batch(operations);
   }
   // Dezembro: Tarcísio confirmado no Adulto 2x (R$150). Inserção única sem duplicar cadastro nem pagamentos.
   const tarcisioMigrated=await db.prepare("SELECT value FROM settings WHERE key='dec_2026_tarcisio_a2_v1'").first();
   if(!tarcisioMigrated){
    const allNames=(await db.prepare("SELECT id,name,active,archived_at,plan FROM students").all()).results;
    const tarcisio=allNames.find(s=>norm(s.name)==='tarcisio'||norm(s.name).startsWith('tarcisio '));
    const statements=[];
    if(!tarcisio){
     const id=crypto.randomUUID();
     statements.push(db.prepare("INSERT INTO students(id,name,plan,coach,active) VALUES(?,'Tarcísio','A2',0,1)").bind(id));
     statements.push(db.prepare("INSERT INTO monthly_records(student_id,month,included,paid_cents,discount_cents,plan_price_cents) VALUES(?,'2026-12',1,0,0,15000)").bind(id));
    }else if(tarcisio.active&&!tarcisio.archived_at){
     statements.push(db.prepare("INSERT INTO monthly_records(student_id,month,included,paid_cents,discount_cents,plan_price_cents) VALUES(?,'2026-12',1,0,0,15000) ON CONFLICT(student_id,month) DO NOTHING").bind(tarcisio.id));
    }
    statements.push(db.prepare("DELETE FROM pending_enrollments WHERE month='2026-12' AND name='Tarcísio'"));
    statements.push(db.prepare("INSERT OR IGNORE INTO settings(key,value) VALUES('dec_2026_tarcisio_a2_v1','confirmed_adulto_2x')"));
    await db.batch(statements);
   }

   // Conferência fotográfica de 10/12: fotografia do estado dos contratos, NÃO fechamento nem recebimento.
   await db.prepare("CREATE TABLE IF NOT EXISTS photographed_contracts(competence TEXT NOT NULL,name TEXT NOT NULL,plan TEXT NOT NULL,contract_status TEXT NOT NULL,contract_start TEXT NOT NULL,contract_end TEXT NOT NULL,source TEXT NOT NULL,PRIMARY KEY(competence,name,plan))").run();
   const importedContracts=await db.prepare("SELECT value FROM settings WHERE key='nov_2026_photo_contracts_v1'").first();
   if(!importedContracts){
    const records=[{"plan":"A1","name":"Ana Vitória Buhrer","status":"bloqueado","start":"2026-11-05","end":"2026-12-05"},{"plan":"A1","name":"Caroline Raiane de Almeida Lara dos Reis","status":"ativo","start":"2026-11-14","end":"2026-12-14"},{"plan":"A1","name":"Emanuelly Paola dos Santos","status":"bloqueado","start":"2026-11-05","end":"2026-12-05"},{"plan":"A1","name":"Erika Caroline P. Monteiro","status":"ativo","start":"2026-11-12","end":"2026-12-12"},{"plan":"A1","name":"Franciely Aparecida Campos","status":"ativo","start":"2026-11-20","end":"2026-12-20"},{"plan":"A1","name":"Jaine Vitoria Pereira","status":"bloqueado","start":"2026-11-05","end":"2026-12-05"},{"plan":"A1","name":"Mislei Maia Corrêa","status":"bloqueado","start":"2026-11-09","end":"2026-12-09"},{"plan":"A1","name":"Yasmin Fehlauer","status":"bloqueado","start":"2026-11-05","end":"2026-12-05"},{"plan":"A2","name":"Adriele Bastos Zepechoka","status":"ativo","start":"2026-12-03","end":"2027-01-03"},{"plan":"A2","name":"Amanda Barboza","status":"ativo","start":"2026-11-14","end":"2026-12-14"},{"plan":"A2","name":"Bianca Aparecida Ripka","status":"bloqueado","start":"2026-11-09","end":"2026-12-09"},{"plan":"A2","name":"Carmem Tatiane Nogueira","status":"ativo","start":"2026-11-19","end":"2026-12-19"},{"plan":"A2","name":"Clarisse Gonsalves Ripka","status":"ativo","start":"2026-12-10","end":"2027-01-10"},{"plan":"A2","name":"Elisangela Cristina Barbosa","status":"ativo","start":"2026-11-14","end":"2026-12-14"},{"plan":"A2","name":"Erica da Maia Nunes","status":"ativo","start":"2026-11-13","end":"2026-12-13"},{"plan":"A2","name":"Jackelyne Bianca da Silva Ferro","status":"ativo","start":"2026-11-12","end":"2026-12-12"},{"plan":"A2","name":"Manuela de Faria","status":"ativo","start":"2026-11-19","end":"2026-12-19"},{"plan":"A2","name":"Maria Eduarda Valim","status":"ativo","start":"2026-11-26","end":"2026-12-26"},{"plan":"A2","name":"Maria Fernanda Dubiela","status":"ativo","start":"2026-12-17","end":"2027-01-17"},{"plan":"A2","name":"Pietra Valentina de Souza","status":"ativo","start":"2026-12-03","end":"2027-01-03"},{"plan":"A2","name":"Regiane Aparecida Barros da Rocha","status":"ativo","start":"2026-11-13","end":"2026-12-13"},{"plan":"A2","name":"Ricardo Luiz Redon","status":"ativo","start":"2026-12-29","end":"2027-01-29"},{"plan":"A3","name":"Francielle dos Santos","status":"ativo","start":"2026-11-13","end":"2026-12-13"},{"plan":"A3","name":"Hilda Mari Seluzniack da Rocha","status":"ativo","start":"2026-11-13","end":"2026-12-13"},{"plan":"A3","name":"Jessica Patricia de Moraes","status":"ativo","start":"2026-12-03","end":"2027-01-03"},{"plan":"A3","name":"Juliana Campanholo","status":"bloqueado","start":"2026-11-09","end":"2026-12-09"},{"plan":"A3","name":"Kawany Kettelin Magalhaes","status":"ativo","start":"2026-12-05","end":"2027-01-05"},{"plan":"A3","name":"Manuela do Amaral Palu","status":"ativo","start":"2026-12-08","end":"2027-01-08"},{"plan":"A3","name":"Marlus Wesley Prestes","status":"ativo","start":"2026-11-14","end":"2026-12-14"},{"plan":"A3","name":"Matheus Gonsalves das Neves","status":"ativo","start":"2026-11-20","end":"2026-12-20"},{"plan":"A3","name":"Nataly dos Santos","status":"ativo","start":"2026-11-13","end":"2026-12-13"},{"plan":"A4","name":"Andresa Roberta Ramos","status":"ativo","start":"2026-12-03","end":"2027-01-03"},{"plan":"K1","name":"Antony Gabriel Luz Lima","status":"ativo","start":"2026-12-04","end":"2027-01-04"},{"plan":"K1","name":"Bento Klentz Lecheta","status":"bloqueado","start":"2026-11-03","end":"2026-12-03"},{"plan":"K1","name":"Davi Nogueira Leal","status":"ativo","start":"2026-11-14","end":"2026-12-14"},{"plan":"K1","name":"Eloah Ivankio","status":"ativo","start":"2026-11-21","end":"2026-12-21"},{"plan":"K1","name":"Emily Alves Moro","status":"ativo","start":"2026-12-10","end":"2027-01-10"},{"plan":"K1","name":"Jorge Henrique dos Santos Fagundes","status":"ativo","start":"2026-12-04","end":"2027-01-04"},{"plan":"K1","name":"Juan Eduardo de Oliveira da Silva","status":"ativo","start":"2026-11-17","end":"2026-12-17"},{"plan":"K1","name":"Lorena Lecheta Adorno","status":"ativo","start":"2026-12-03","end":"2027-01-04"},{"plan":"K1","name":"Lorenzo Bastos Buher","status":"ativo","start":"2026-11-22","end":"2026-12-22"},{"plan":"K1","name":"Lorenzo Renato Brunetti","status":"ativo","start":"2026-11-28","end":"2026-12-28"},{"plan":"K1","name":"Maria Clara de Sousa","status":"ativo","start":"2026-12-17","end":"2027-01-17"},{"plan":"K1","name":"Sophia Ribeiro da Silva","status":"ativo","start":"2026-12-10","end":"2027-01-10"},{"plan":"K1","name":"Valentina Ambrosio Bellato","status":"ativo","start":"2026-12-05","end":"2027-01-05"},{"plan":"K1","name":"Valentina Neneve da Rocha","status":"ativo","start":"2026-11-17","end":"2026-12-17"},{"plan":"K2","name":"Antonio Selusnak Neto","status":"ativo","start":"2026-11-23","end":"2026-12-23"},{"plan":"K2","name":"Mariah Victoria Nascimento da Rocha Cottes","status":"ativo","start":"2026-11-26","end":"2026-12-26"}];
    const queries=records.map(s=>db.prepare("INSERT OR IGNORE INTO photographed_contracts(competence,name,plan,contract_status,contract_start,contract_end,source) VALUES('2026-11',?,?,?,?,?,'fotos_modalidades_10_12')").bind(s.name,s.plan,s.status,s.start,s.end));
    queries.push(db.prepare("INSERT OR IGNORE INTO settings(key,value) VALUES('nov_2026_photo_contracts_v1','48_contracts_excluding_tarcisio_unverified_november')"));
    await db.batch(queries);
   }
   // Confirmação explícita do gestor: os 48 contratos da relação de novembro são alunos ativos,
   // inclusive os marcados como bloqueados na captura. Preservamos o status original fotografado.
   const contractColumns=(await db.prepare("PRAGMA table_info(photographed_contracts)").all()).results.map(x=>x.name);
   if(!contractColumns.includes('confirmed_active'))await db.prepare("ALTER TABLE photographed_contracts ADD COLUMN confirmed_active INTEGER").run();
   const confirmedActive=await db.prepare("SELECT value FROM settings WHERE key='nov_2026_48_active_confirmed_v1'").first();
   if(!confirmedActive){
    await db.batch([
     db.prepare("UPDATE photographed_contracts SET confirmed_active=1 WHERE competence='2026-11'"),
     db.prepare("INSERT OR IGNORE INTO settings(key,value) VALUES('nov_2026_48_active_confirmed_v1','48_ativos_confirmados_pelo_gestor_tarcisio_fora')") 
    ]);
   }
   // Dezembro 2026 segue a mesma lista de 48 alunos confirmados em novembro,
   // mais Tarcísio. Migração única, sem duplicação e sem zerar pagamentos ou descontos.
   const decemberRosterDone=await db.prepare("SELECT value FROM settings WHERE key='dec_2026_from_48_photos_v1'").first();
   if(!decemberRosterDone){
    const roster=(await db.prepare("SELECT name,plan FROM photographed_contracts WHERE competence='2026-11' AND confirmed_active=1 ORDER BY name").all()).results;
    if(roster.length===48){
     const existing=(await db.prepare("SELECT id,name,plan,active,archived_at FROM students").all()).results;
     const claims=new Set(),ops=[],matchedIds=new Set(),unresolved=[];
     const validFirstName=name=>norm(name).split(' ')[0];
     for(const item of roster){
      const target=norm(item.name),exact=existing.filter(s=>norm(s.name)===target&&!claims.has(s.id));
      let student=exact.length===1?exact[0]:null;
      if(!student){
       // Encontrar o mesmo aluno em um cadastro de nome abreviado; jamais usar apelidos ambíguos.
       const first=validFirstName(item.name),last=target.split(' ').at(-1);
       const candidates=existing.filter(s=>!claims.has(s.id)&&validFirstName(s.name)===first&&(
        norm(s.name).split(' ').at(-1)===last||
        norm(s.name)===first||
        target.startsWith(norm(s.name)+' ')
       ));
       if(candidates.length===1)student=candidates[0];
      }
      if(!student){
       const first=validFirstName(item.name);
       const possible=existing.filter(s=>!claims.has(s.id)&&validFirstName(s.name)===first);
       // Criar só quando não existe cadastro possivelmente correspondente.
       if(possible.length){unresolved.push(item.name);continue;}
       student={id:crypto.randomUUID(),name:item.name,plan:item.plan,active:1};
       existing.push(student);
       ops.push(db.prepare("INSERT INTO students(id,name,plan,coach,active) VALUES(?,?,?,?,1)").bind(student.id,item.name,item.plan,0));
      }else if(!student.active||student.archived_at){
       ops.push(db.prepare("UPDATE students SET active=1,archived_at=NULL WHERE id=?").bind(student.id));
      }
      claims.add(student.id);matchedIds.add(student.id);
      const cost=PRICES[item.plan];
      ops.push(db.prepare("INSERT INTO monthly_records(student_id,month,included,paid_cents,discount_cents,plan_price_cents,plan_code) VALUES(?,'2026-12',1,0,0,?,?) ON CONFLICT(student_id,month) DO UPDATE SET included=1,plan_code=excluded.plan_code,plan_price_cents=CASE WHEN monthly_records.paid_cents=0 AND monthly_records.discount_cents=0 THEN excluded.plan_price_cents ELSE monthly_records.plan_price_cents END").bind(student.id,cost,item.plan));
     }
     // Não desativar pessoas fora da lista: apenas retirá-las de dezembro, se não houver pagamentos.
     // Tarcísio permanece em dezembro por ser a entrada adicional já confirmada.
     const decemberExtras=(await db.prepare("SELECT r.student_id,s.name,r.paid_cents FROM monthly_records r JOIN students s ON s.id=r.student_id WHERE r.month='2026-12' AND r.included=1").all()).results;
     for(const extra of decemberExtras){
      if(!matchedIds.has(extra.student_id)&&!norm(extra.name).startsWith('tarcisio')&&extra.paid_cents===0)
       ops.push(db.prepare("UPDATE monthly_records SET included=0 WHERE month='2026-12' AND student_id=?").bind(extra.student_id));
     }
     ops.push(db.prepare("INSERT OR IGNORE INTO settings(key,value) VALUES('dec_2026_from_48_photos_v1',?)").bind(JSON.stringify({matched:matchedIds.size,unresolved})));
     await db.batch(ops);
    }
   }
   // Dezembro: vincular apenas os Kids identificados anteriormente como alunos de Carlinhos.
   const coachDecDone=await db.prepare("SELECT value FROM settings WHERE key='coach_dec_2026_known_kids_v1'").first();
   if(!coachDecDone){
    const names=['Davi Nogueira','Lorenzo Bastos','Valentina Neneve','Maria Clara','Emily Alves','Sophia Ribeiro','Valentina Ambrosio','Antonio Selusnak','Lucas dos Passos'];
    const all=(await db.prepare("SELECT id,name,plan FROM students").all()).results;
    const ops=[];
    for(const s of all){
     if(s.plan[0]!=='K')continue;
     const n=norm(s.name);
     if(names.some(name=>n===norm(name)||n.startsWith(norm(name)+' '))){
      ops.push(db.prepare("UPDATE students SET coach=1 WHERE id=?").bind(s.id));
      ops.push(db.prepare("UPDATE monthly_records SET coach_code='carlinhos' WHERE month='2026-12' AND student_id=? AND coach_code IS NULL").bind(s.id));
     }
    }
    ops.push(db.prepare("INSERT OR IGNORE INTO settings(key,value) VALUES('coach_dec_2026_known_kids_v1','known_kids_only')"));
    await db.batch(ops);
   }
   // Tarcísio só foi matriculado em dezembro: não contar em novembro, sem apagar pagamentos.
   const tarcisioNovFlag=await db.prepare("SELECT value FROM settings WHERE key='nov_2026_exclude_tarcisio_v1'").first();
   if(!tarcisioNovFlag){
    const candidate=(await db.prepare("SELECT id,name FROM students").all()).results.filter(s=>norm(s.name).startsWith('tarcisio'));
    const commands=candidate.map(s=>db.prepare("UPDATE monthly_records SET included=0 WHERE student_id=? AND month='2026-11'").bind(s.id));
    commands.push(db.prepare("INSERT OR IGNORE INTO settings(key,value) VALUES('nov_2026_exclude_tarcisio_v1','excluded_only_nov')"));
    await db.batch(commands);
   }
   await db.prepare("INSERT OR IGNORE INTO closure_sources(month,source_key,student_count,gross_cents,maraci_cents,lucas_70_cents,carlinhos_cents,internship_cents,notes) VALUES('2026-09','fechamento_maraci_13_10',35,532900,159870,373030,99000,40000,'Fechamento separado, recebido em outubro: comissão Adultos R$ 2.786,70; Kids R$ 639 anotados; total R$ 3.425,70; contribuição Maraci estágio R$ 120; a receber R$ 3.545,70; repasse Carlinhos R$ 1.390 pago; resultado Lucas informado R$ 2.155,70. Divergência Kids R$ 54: 70% de R$ 990 = R$ 693.')").run();

  })().catch(error=>{schemaReady=null;throw error});
 }
 await schemaReady;
}
async function api(req,env){
 const u=new URL(req.url),p=u.pathname,m=req.method;
 if(p==='/api/health'&&m==='GET')return j({app:'inspire-cross-gestao',version:'2026-12-11-carlinhos-lista-sincronizada',databaseBinding:!!env.DB,automaticDatabaseSetup:true,adminEmailPresent:!!env.ADMIN_EMAIL,adminPasswordPresent:!!env.ADMIN_PASSWORD,sessionSecretPresent:!!env.SESSION_SECRET,sessionSecretLengthValid:!!(env.SESSION_SECRET&&env.SESSION_SECRET.length>=32),loginConfigured:!!(env.ADMIN_PASSWORD&&env.SESSION_SECRET&&env.SESSION_SECRET.length>=32)});
 const missing=[!env.DB?'DB':null,!env.ADMIN_PASSWORD?'ADMIN_PASSWORD':null,(!env.SESSION_SECRET||env.SESSION_SECRET.length<32)?'SESSION_SECRET':null].filter(Boolean);
 if(missing.length)return j({error:'Falta configurar na Cloudflare: '+missing.join(', ')+'.'},503);
 await ensureSchema(env.DB);
 if(m!=='GET'&&req.headers.get('origin')&&req.headers.get('origin')!==u.origin)return j({error:'Origem não autorizada'},403);
 if(p==='/api/staff/enroll'&&m==='POST'){
  const b=await body(req);
  if(!b||typeof b.code!=='string'||!/^[-_A-Za-z0-9]{20,80}$/.test(b.code)||typeof b.password!=='string'||b.password.length<10||b.password.length>128)return j({error:'Convite inválido ou senha muito curta'},400);
  const invite=await env.DB.prepare("SELECT code_hash,expires_at FROM staff_invites WHERE username='carlinhos'").first();
  const codeHash=await sign(env.SESSION_SECRET,'convite:'+b.code);
  if(!invite||invite.expires_at<Date.now()||!same(codeHash,invite.code_hash))return j({error:'Convite expirado ou inválido'},403);
  const salt=crypto.randomUUID(),hash=await hashStaff(b.password,salt);
  await env.DB.batch([
   env.DB.prepare("INSERT INTO staff_accounts(username,salt,password_hash,enabled) VALUES('carlinhos',?,?,1) ON CONFLICT(username) DO UPDATE SET salt=excluded.salt,password_hash=excluded.password_hash,enabled=1,updated_at=CURRENT_TIMESTAMP").bind(salt,hash),
   env.DB.prepare("DELETE FROM staff_invites WHERE username='carlinhos'")
  ]);
  return j({ok:true,username:'carlinhos'});
 }
 if(p==='/api/login'&&m==='POST'){
  const b=await body(req);
  if(!b||typeof b.password!=='string'||b.password.length>256)return j({error:'Credenciais inválidas'},401);
  const username=nameOf(b.username).toLowerCase(),admin=!username;
  let role=null;
  if(admin&&same(b.password,env.ADMIN_PASSWORD))role='admin';
  if(username==='carlinhos'){
   const account=await env.DB.prepare("SELECT salt,password_hash,enabled FROM staff_accounts WHERE username='carlinhos'").first();
   if(account&&account.enabled&&same(await hashStaff(b.password,account.salt),account.password_hash))role='staff';
  }
  if(!role)return j({error:'Senha ou usuário incorreto'},401);
  const expiry=String(Date.now()+12*3600*1000),account=role==='staff'?await env.DB.prepare("SELECT password_hash FROM staff_accounts WHERE username='carlinhos'").first():null,sig=await sign(env.SESSION_SECRET,role+':'+expiry+(account?':'+account.password_hash:''));
  const response=j({ok:true,role});response.headers.set('set-cookie',session(role+'.'+expiry+'.'+sig,43200));return response;
 }
 const role=await roleOf(req,env);
 if(!role)return j({error:'Faça login'},401);
 if(p==='/api/me'&&m==='GET')return j({role});
 if(p==='/api/logout'&&m==='POST'){const response=j({ok:true});response.headers.set('set-cookie',session('',0));return response;}
 if(p==='/api/staff/invite'&&m==='POST'){
  if(role!=='admin')return j({error:'Acesso restrito ao administrador'},403);
  const random=new Uint8Array(24);crypto.getRandomValues(random);
  const code=b64(random),hash=await sign(env.SESSION_SECRET,'convite:'+code),expires=Date.now()+48*3600*1000;
  await env.DB.prepare("INSERT INTO staff_invites(username,code_hash,expires_at) VALUES('carlinhos',?,?) ON CONFLICT(username) DO UPDATE SET code_hash=excluded.code_hash,expires_at=excluded.expires_at").bind(hash,expires).run();
  return j({code,expiresAt:new Date(expires).toISOString(),username:'carlinhos'});
 }
 if(p==='/api/staff/access'&&m==='GET'){
  if(role!=='admin')return j({error:'Acesso restrito ao administrador'},403);
  const account=await env.DB.prepare("SELECT username,enabled,updated_at FROM staff_accounts WHERE username='carlinhos'").first();
  return j({configured:!!account,enabled:!!account?.enabled,username:'carlinhos'});
 }
 if(p==='/api/staff/access'&&m==='POST'){
  if(role!=='admin')return j({error:'Acesso restrito ao administrador'},403);
  const b=await body(req);
  if(!b||typeof b.password!=='string'||b.password.length<10||b.password.length>128)return j({error:'Escolha senha de 10 a 128 caracteres'},400);
  const salt=crypto.randomUUID(),hash=await hashStaff(b.password,salt);
  await env.DB.prepare("INSERT INTO staff_accounts(username,salt,password_hash,enabled) VALUES('carlinhos',?,?,1) ON CONFLICT(username) DO UPDATE SET salt=excluded.salt,password_hash=excluded.password_hash,enabled=1,updated_at=CURRENT_TIMESTAMP").bind(salt,hash).run();
  return j({ok:true,username:'carlinhos'});
 }
 if(p==='/api/staff/access'&&m==='DELETE'){
  if(role!=='admin')return j({error:'Acesso restrito ao administrador'},403);
  await env.DB.prepare("UPDATE staff_accounts SET enabled=0,updated_at=CURRENT_TIMESTAMP WHERE username='carlinhos'").run();return j({ok:true});
 }

 // Consulta da lista de treino do Carlinhos. Sem dados de pagamentos, valores ou dados de outros professores.
 if(p==='/api/staff/roster'&&m==='GET'){
  const selected=u.searchParams.get('month');
  if(!monthOk(selected))return j({error:'Mês inválido'},400);
  const rows=(await env.DB.prepare("SELECT s.id,s.name,COALESCE(r.plan_code,s.plan) plan,s.active,s.archived_at,COALESCE(r.coach_code,CASE WHEN s.coach=1 THEN 'carlinhos' ELSE 'lucas' END) professor,COALESCE(c.status,'') coach_roster_status,r.included has_inclusion FROM students s LEFT JOIN monthly_records r ON r.student_id=s.id AND r.month=? LEFT JOIN coach_roster c ON c.student_id=s.id AND c.month=? AND c.coach='carlinhos' WHERE substr(COALESCE(r.plan_code,s.plan),1,1)='K' AND (r.student_id IS NOT NULL OR c.student_id IS NOT NULL) ORDER BY s.name").bind(selected,selected).all()).results;
  const members=rows.filter(s=>s.coach_roster_status==='active'||(s.coach_roster_status!=='removed'&&s.professor==='carlinhos'&&s.active&&!s.archived_at));
  return j({month:selected,members:members.map(s=>({id:s.id,name:s.name,plan:s.plan})),count:members.length,notice:'Lista de controle do professor. Matrículas e cobranças dependem de confirmação do administrador.'});
 }
 if(p==='/api/staff/roster'&&m==='POST'){
  if(role!=='staff')return j({error:'Acesso exclusivo do professor'},403);
  const b=await body(req),name=nameOf(b?.name),plan=b?.plan;
  if(!b||!monthOk(b.month)||!name||name.length>180||!['K1','K2'].includes(plan))return j({error:'Informe nome, mês e plano Kids válidos'},400);
  const candidates=(await env.DB.prepare("SELECT id,name,plan,active,archived_at FROM students").all()).results.filter(s=>norm(s.name)===norm(name));
  if(candidates.length>1)return j({error:'Nome duplicado no cadastro. Peça ao administrador para conferir.'},409);
  const existing=candidates[0],id=existing?.id||crypto.randomUUID();
  if(existing&&existing.plan[0]!=='K')return j({error:'Este aluno está em outro grupo. Peça ao administrador para conferir.'},409);
  const actions=[];
  if(!existing){
   actions.push(env.DB.prepare("INSERT INTO students(id,name,plan,coach,active) VALUES(?,?,?,1,1)").bind(id,name,plan));
   // Novo cadastro do professor fica fora do faturamento até aprovação do administrador.
   actions.push(env.DB.prepare("INSERT INTO monthly_records(student_id,month,included,paid_cents,discount_cents,plan_price_cents,plan_code,coach_code) VALUES(?,?,0,0,0,?,?,?)").bind(id,b.month,PRICES[plan],plan,'carlinhos'));
  }else{
   const record=await env.DB.prepare("SELECT student_id FROM monthly_records WHERE student_id=? AND month=?").bind(id,b.month).first();
   if(!record)actions.push(env.DB.prepare("INSERT INTO monthly_records(student_id,month,included,paid_cents,discount_cents,plan_price_cents,plan_code,coach_code) VALUES(?,?,0,0,0,?,?,?)").bind(id,b.month,PRICES[plan],plan,'carlinhos'));
  }
  actions.push(env.DB.prepare("INSERT INTO coach_roster(student_id,month,coach,status) VALUES(? ,?,'carlinhos','active') ON CONFLICT(student_id,month,coach) DO UPDATE SET status='active',updated_at=CURRENT_TIMESTAMP").bind(id,b.month));
  await env.DB.batch(actions);
  return j({ok:true,id,newStudent:!existing,billingUnchanged:!!existing,requiresAdminConfirmation:true});
 }
 if(p==='/api/staff/roster'&&m==='DELETE'){
  if(role!=='staff')return j({error:'Acesso exclusivo do professor'},403);
  const b=await body(req);
  if(!b||!monthOk(b.month)||typeof b.id!=='string'||!/^[a-zA-Z0-9-]{1,100}$/.test(b.id))return j({error:'Dados inválidos'},400);
  const student=await env.DB.prepare("SELECT s.id,s.plan,COALESCE(r.coach_code,CASE WHEN s.coach=1 THEN 'carlinhos' ELSE 'lucas' END) prof,COALESCE(c.status,'') state FROM students s LEFT JOIN monthly_records r ON r.student_id=s.id AND r.month=? LEFT JOIN coach_roster c ON c.student_id=s.id AND c.month=? AND c.coach='carlinhos' WHERE s.id=?").bind(b.month,b.month,b.id).first();
  if(!student||student.plan[0]!=='K'||!(student.state==='active'||student.prof==='carlinhos'&&student.state!=='removed'))return j({error:'Aluno não está na sua lista'},404);
  await env.DB.prepare("INSERT INTO coach_roster(student_id,month,coach,status) VALUES(? ,?,'carlinhos','removed') ON CONFLICT(student_id,month,coach) DO UPDATE SET status='removed',updated_at=CURRENT_TIMESTAMP").bind(b.id,b.month).run();
  return j({ok:true,globalStudentPreserved:true,paymentsPreserved:true});
 }
 if(p==='/api/staff/stage'&&m==='GET'){
  const month=u.searchParams.get('month')||new Date().toISOString().slice(0,7);
  if(!monthOk(month))return j({error:'Mês inválido'},400);
  const query=role==='admin'?"SELECT id,date,kind,grp,start_time,end_time,note,actor FROM stage_entries WHERE substr(date,1,7)=? ORDER BY date,start_time":"SELECT id,date,kind,grp,start_time,end_time,note,actor FROM stage_entries WHERE substr(date,1,7)=? AND actor='carlinhos' ORDER BY date,start_time";
  const items=(await env.DB.prepare(query).bind(month).all()).results;
  return j({items:items.map(s=>({id:s.id,date:s.date,kind:s.kind,group:s.grp,start:s.start_time,end:s.end_time,note:s.note,actor:s.actor}))});
 }
 // Ponto rápido: apenas aulas regulares (terça/quinta) ou extras, sem duplicar lançamentos.
 if(p==='/api/staff/quick'&&m==='POST'){
  if(role!=='staff')return j({error:'Acesso exclusivo do professor'},403);
  const b=await body(req),slots={primeira:[['18:15','19:15','Apoio ao treino']],segunda:[['19:15','20:15','Cross Kids']],duas:[['18:15','19:15','Apoio ao treino'],['19:15','20:15','Cross Kids']],extra:[['19:00','20:00','Aula extra']]};
  if(!b||!valDate(b.date)||!slots[b.slot])return j({error:'Data ou aula inválida'},400);
  const day=new Date(b.date+'T12:00:00Z').getUTCDay();
  if(b.slot!=='extra'&&day!==2&&day!==4)return j({error:'Aulas regulares apenas às terças e quintas'},400);
  const now=new Intl.DateTimeFormat('sv-SE',{timeZone:'America/Sao_Paulo',year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date());
  if(b.date>now)return j({error:'Não é possível marcar uma aula futura'},400);
  let added=0;
  for(const [start,end,group] of slots[b.slot]){
   const kind=b.slot==='extra'?'extra':'presenca';
   const existing=await env.DB.prepare("SELECT id FROM stage_entries WHERE date=? AND kind=? AND start_time=?").bind(b.date,kind,start).first();
   if(existing)continue;
   await env.DB.prepare("INSERT INTO stage_entries(id,date,kind,grp,start_time,end_time,note,actor) VALUES(?,?,?,?,?,?,?,?)").bind(crypto.randomUUID(),b.date,kind,group,start,end,'Registrado pelo professor via ponto digital','carlinhos').run();added++;
  }
  return j({added});
 }
 if(role!=='admin'&&p!=='/api/stage'&&!p.match(/^\/api\/stage\/[a-zA-Z0-9-]+$/))return j({error:'Acesso restrito ao administrador'},403);
 if(p==='/api/state'&&m==='GET'){
  const month=u.searchParams.get('month')||new Date().toISOString().slice(0,7);
  if(!monthOk(month))return j({error:'Mês inválido'},400);
  const list=await students(env,month),setting=await env.DB.prepare("SELECT value FROM settings WHERE key='internship_cents'").first(),closure=await env.DB.prepare('SELECT * FROM monthly_closures WHERE month=?').bind(month).first();
  const stage=(await env.DB.prepare("SELECT id,date,kind,grp,start_time,end_time,note,actor FROM stage_entries WHERE substr(date,1,7)=? ORDER BY date,start_time").bind(month).all()).results;
  const pending=(await env.DB.prepare('SELECT name,notes FROM pending_enrollments WHERE month=? ORDER BY name').bind(month).all()).results;
  const coachChanges=(await env.DB.prepare("SELECT c.student_id id,s.name,COALESCE(r.plan_code,s.plan) plan,c.status,c.updated_at updatedAt,COALESCE(r.coach_code,CASE WHEN s.coach=1 THEN 'carlinhos' ELSE 'lucas' END) currentProfessor,COALESCE(r.included,0) included FROM coach_roster c JOIN students s ON s.id=c.student_id LEFT JOIN monthly_records r ON r.student_id=s.id AND r.month=c.month WHERE c.month=? AND c.coach='carlinhos' ORDER BY s.name").bind(month).all()).results;
  return j({coachChanges,month,receivingMonth:receivingMonth(month),dueDate:dueDate(month),students:list,pendingEnrollments:pending,closure:closure?{month:closure.month,students:closure.month==='2026-10'&&closure.student_count===0?null:closure.student_count,gross:closure.gross_cents/100,received:closure.received_cents===null?null:closure.received_cents/100,maraci:closure.maraci_cents/100,carlinhos:closure.carlinhos_cents/100,internship:closure.internship_cents/100,extras:closure.extras_cents===null?null:closure.extras_cents/100,status:closure.status,notes:closure.notes}:null,internship:Number(setting?.value||40000)/100,stage:stage.map(s=>({id:s.id,date:s.date,kind:s.kind,group:s.grp,start:s.start_time,end:s.end_time,note:s.note,actor:s.actor}))});
 }
 if(p==='/api/photographed-contracts'&&m==='GET'){
  const selected=u.searchParams.get('month');
  if(!monthOk(selected))return j({error:'Mês inválido'},400);
  const rows=(await env.DB.prepare("SELECT name,plan,contract_status status,contract_start start,contract_end end,confirmed_active confirmedActive FROM photographed_contracts WHERE competence=? ORDER BY plan,name").bind(selected).all()).results;
  return j({month:selected,contracts:rows,notice:'48 alunos da relação de novembro confirmados como ativos pelo gestor. A coluna status preserva o estado técnico das fotografias, que pode indicar bloqueio posterior. Tarcísio fora de novembro. Os pagamentos continuam não confirmados.'});
 }
 if(p==='/api/history-sources'&&m==='GET'){
  const month=u.searchParams.get('month');
  if(!monthOk(month))return j({error:'Mês inválido'},400);
  const rows=(await env.DB.prepare("SELECT * FROM closure_sources WHERE month=? ORDER BY source_key").bind(month).all()).results;
  return j({month,sources:rows.map(x=>({source:x.source_key,students:x.student_count,gross:x.gross_cents===null?null:x.gross_cents/100,maraci:x.maraci_cents===null?null:x.maraci_cents/100,lucas70:x.lucas_70_cents===null?null:x.lucas_70_cents/100,notes:x.notes}))});
 }
 if(p==='/api/analytics'&&m==='GET'){
  const closures=(await env.DB.prepare("SELECT * FROM monthly_closures ORDER BY month").all()).results;
  const monthRows=(await env.DB.prepare("SELECT r.month,s.id,s.plan,s.coach,s.active,s.archived_at,r.included,r.paid_cents,r.discount_cents,r.plan_price_cents FROM monthly_records r JOIN students s ON s.id=r.student_id ORDER BY r.month").all()).results;
  const grouped=new Map();
  for(const r of monthRows){
   if(!grouped.has(r.month))grouped.set(r.month,{month:r.month,students:0,gross:0,received:0,maraci:0,carlinhos:0,discounts:0,status:'registros',hasRecords:true});
   const o=grouped.get(r.month);
   if(!r.included)continue;
   const price=r.plan_price_cents>0?r.plan_price_cents:PRICES[r.plan];
   const due=Math.max(0,price-r.discount_cents);
   o.students++;o.gross+=due;o.received+=r.paid_cents;o.discounts+=r.discount_cents;
   o.maraci+=Math.round(due*.3);
   if(r.coach&&r.plan[0]==='K')o.carlinhos+=Math.round(due*.3);
  }
  const map=new Map(closures.map(x=>[x.month,{month:x.month,students:x.month==='2026-10'&&x.student_count===0?null:x.student_count,gross:x.gross_cents/100,received:x.received_cents===null?null:x.received_cents/100,maraci:x.maraci_cents/100,carlinhos:x.carlinhos_cents/100,internship:x.internship_cents/100,extras:x.extras_cents===null?null:x.extras_cents/100,notes:x.notes,status:x.status,hasRecords:false}]));
  for(const [key,row] of grouped){if(row.students===0)continue;const prev=map.get(key);if(prev)continue;map.set(key,{...row,gross:row.gross/100,received:row.received/100,maraci:row.maraci/100,carlinhos:row.carlinhos/100,discounts:row.discounts/100,internship:prev?.internship??400,extras:prev?.extras??null,notes:prev?.notes??'',status:'registros',hasRecords:true});}
  return j({months:[...map.values()].sort((a,b)=>a.month.localeCompare(b.month)).map(x=>({...x,receivingMonth:receivingMonth(x.month),dueDate:dueDate(x.month)})),reference:'Valores em referência não são recebimentos confirmados. Para comparar, registre o fechamento de cada mês.'});
 }
 if(p==='/api/closures'&&m==='POST'){
  const b=await body(req);
  if(!b||!monthOk(b.month)||!Number.isInteger(b.students)||b.students<0||b.students>10000||!payment(b.gross)||!(b.received===null||payment(b.received))||!payment(b.maraci)||!payment(b.carlinhos)||!payment(b.internship)||!(b.extras===null||payment(b.extras))||!['referencia','fechado'].includes(b.status)||String(b.notes||'').length>1000)return j({error:'Fechamento inválido'},400);
  await env.DB.prepare("INSERT INTO monthly_closures(month,student_count,gross_cents,received_cents,maraci_cents,carlinhos_cents,internship_cents,extras_cents,notes,status,updated_at) VALUES(?,?,?,?,?,?,?,?,?,?,CURRENT_TIMESTAMP) ON CONFLICT(month) DO UPDATE SET student_count=excluded.student_count,gross_cents=excluded.gross_cents,received_cents=excluded.received_cents,maraci_cents=excluded.maraci_cents,carlinhos_cents=excluded.carlinhos_cents,internship_cents=excluded.internship_cents,extras_cents=excluded.extras_cents,notes=excluded.notes,status=excluded.status,updated_at=CURRENT_TIMESTAMP").bind(b.month,b.students,Math.round(b.gross*100),b.received===null?null:Math.round(b.received*100),Math.round(b.maraci*100),Math.round(b.carlinhos*100),Math.round(b.internship*100),b.extras===null?null:Math.round(b.extras*100),String(b.notes||''),b.status).run();
  return j({ok:true});
 }
 if(p==='/api/students/month-membership'&&m==='POST'){
  const b=await body(req);
  if(!b||!monthOk(b.month)||!Array.isArray(b.ids)||!b.ids.length||b.ids.length>500||typeof b.included!=='boolean'||b.ids.some(id=>typeof id!=='string'||!/^[a-zA-Z0-9-]{1,100}$/.test(id))||new Set(b.ids).size!==b.ids.length)return j({error:'Seleção ou mês inválido'},400);
  const placeholders=b.ids.map(()=>'?').join(',');
  const selected=(await env.DB.prepare('SELECT id,plan,active,archived_at FROM students WHERE id IN ('+placeholders+')').bind(...b.ids).all()).results;
  if(selected.length!==b.ids.length)return j({error:'Algum aluno não foi encontrado. Atualize a tela.'},409);
  if(b.included&&selected.some(s=>!s.active||s.archived_at))return j({error:'Reative matrículas arquivadas antes de incluir no mês.'},400);
  const statements=selected.map(s=>env.DB.prepare('INSERT INTO monthly_records(student_id,month,included,paid_cents,discount_cents,plan_price_cents) VALUES(?,?,?,0,0,?) ON CONFLICT(student_id,month) DO UPDATE SET included=excluded.included').bind(s.id,b.month,b.included?1:0,PRICES[s.plan]));
  await env.DB.batch(statements);
  return j({ok:true,updated:selected.length,month:b.month,included:b.included,historyPreserved:true});
 }
 if(p==='/api/pending-enrollments/confirm'&&m==='POST'){
  const b=await body(req),name=nameOf(b?.name),original=nameOf(b?.original);
  if(!b||!monthOk(b.month)||!hasPlan(b.plan)||!name||name.length>180||!original||original.length>180||typeof b.coach!=='boolean')return j({error:'Informe nome e plano de matrícula válidos'},400);
  const pending=await env.DB.prepare("SELECT name FROM pending_enrollments WHERE month=? AND name=?").bind(b.month,original).first();
  if(!pending)return j({error:'Pré-cadastro não encontrado. Atualize a página.'},404);
  const existing=(await env.DB.prepare("SELECT id,name,active FROM students").all()).results.find(s=>norm(s.name)===norm(name));
  if(existing){
   if(!existing.active)return j({error:'Já existe matrícula arquivada com este nome. Reative-a antes de incluir no mês.'},409);
   await env.DB.batch([
    env.DB.prepare("INSERT INTO monthly_records(student_id,month,included,paid_cents,discount_cents,plan_price_cents) VALUES(?,?,1,0,0,?) ON CONFLICT(student_id,month) DO UPDATE SET included=1").bind(existing.id,b.month,PRICES[b.plan]),
    env.DB.prepare("DELETE FROM pending_enrollments WHERE month=? AND name=?").bind(b.month,original)
   ]);
   return j({ok:true,id:existing.id,reused:true});
  }
  const id=crypto.randomUUID();
  await env.DB.batch([
   env.DB.prepare("INSERT INTO students(id,name,plan,coach,active) VALUES(?,?,?,?,1)").bind(id,name,b.plan,b.coach?1:0),
   env.DB.prepare("INSERT INTO monthly_records(student_id,month,included,paid_cents,discount_cents,plan_price_cents,plan_code,coach_code) VALUES(?,?,1,0,0,?,?,?)").bind(id,b.month,PRICES[b.plan],b.plan,b.coach?"carlinhos":"lucas"),
   env.DB.prepare("DELETE FROM pending_enrollments WHERE month=? AND name=?").bind(b.month,original)
  ]);
  return j({ok:true,id,reused:false});
 }
 if(p==='/api/students/professor'&&m==='POST'){
  const b=await body(req);
  if(!b||!monthOk(b.month)||typeof b.id!=='string'||!/^[a-zA-Z0-9-]{1,100}$/.test(b.id)||!['lucas','carlinhos'].includes(b.professor))return j({error:'Aluno, professor ou competência inválidos'},400);
  const s=await env.DB.prepare("SELECT id FROM students WHERE id=?").bind(b.id).first();
  if(!s)return j({error:'Aluno não encontrado'},404);
  const rec=await env.DB.prepare("SELECT student_id FROM monthly_records WHERE student_id=? AND month=?").bind(b.id,b.month).first();
  if(!rec)return j({error:'Primeiro inclua a matrícula nesta competência'},409);
  await env.DB.batch([
   env.DB.prepare("UPDATE monthly_records SET coach_code=? WHERE student_id=? AND month=?").bind(b.professor,b.id,b.month),
   env.DB.prepare("UPDATE students SET coach=? WHERE id=?").bind(b.professor==='carlinhos'?1:0,b.id)
  ]);
  return j({ok:true,professor:b.professor,month:b.month,historyPreserved:true});
 }
 if(p==='/api/students'&&m==='POST'){
  const b=await body(req);
  if(!b||!nameOf(b.name)||nameOf(b.name).length>180||!hasPlan(b.plan)||!monthOk(b.month))return j({error:'Aluno, plano ou mês inválido'},400);
  const id=crypto.randomUUID();
  await env.DB.batch([
   env.DB.prepare("INSERT INTO students(id,name,plan,coach,active) VALUES(?,?,?,?,1)").bind(id,nameOf(b.name),b.plan,b.coach?1:0),
   env.DB.prepare("INSERT INTO monthly_records(student_id,month,included,paid_cents,discount_cents,plan_price_cents) VALUES(?,?,1,0,0,?)").bind(id,b.month,PRICES[b.plan])
  ]);
  return j({id},201);
 }
 const purge=p.match(/^\/api\/students\/([a-zA-Z0-9-]+)\/purge$/);
 if(purge&&m==='DELETE'){
  const b=await body(req);
  if(!b||b.confirm!=='EXCLUIR')return j({error:'Confirmação obrigatória'},400);
  const archived=await env.DB.prepare("SELECT id,active FROM students WHERE id=?").bind(purge[1]).first();
  if(!archived||archived.active)return j({error:'Arquive antes de excluir definitivamente'},400);
  await env.DB.batch([env.DB.prepare("DELETE FROM monthly_records WHERE student_id=?").bind(purge[1]),env.DB.prepare("DELETE FROM students WHERE id=?").bind(purge[1])]);
  return j({ok:true,deleted:true});
 }
 const pathStudent=p.match(/^\/api\/students\/([a-zA-Z0-9-]+)(?:\/(restore))?$/);
 if(pathStudent){
  const id=pathStudent[1],existing=await env.DB.prepare('SELECT id FROM students WHERE id=?').bind(id).first();
  if(!existing)return j({error:'Aluno não encontrado'},404);
  if(pathStudent[2]==='restore'&&m==='POST'){await env.DB.prepare('UPDATE students SET active=1,archived_at=NULL WHERE id=?').bind(id).run();return j({ok:true});}
  if(m==='DELETE'){await env.DB.prepare('UPDATE students SET active=0,archived_at=? WHERE id=?').bind(new Date().toISOString(),id).run();return j({ok:true,archived:true});}
  if(m==='PUT'){
   const b=await body(req);
   if(!b||!nameOf(b.name)||nameOf(b.name).length>180||!hasPlan(b.plan)||typeof b.active!=='boolean'||typeof b.included!=='boolean'||!monthOk(b.month)||!payment(b.paid)||!payment(b.discount)||b.discount>PRICES[b.plan]/100)return j({error:'Dados inválidos'},400);
   const change=[
    env.DB.prepare('UPDATE students SET name=?,plan=?,coach=?,active=? WHERE id=?').bind(nameOf(b.name),b.plan,b.coach&&b.plan[0]==='K'?1:0,b.active?1:0,id),
    env.DB.prepare('INSERT INTO monthly_records(student_id,month,included,paid_cents,discount_cents,plan_price_cents,plan_code,coach_code) VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(student_id,month) DO UPDATE SET included=excluded.included,paid_cents=excluded.paid_cents,discount_cents=excluded.discount_cents,plan_price_cents=excluded.plan_price_cents,plan_code=excluded.plan_code,coach_code=excluded.coach_code').bind(id,b.month,b.included?1:0,Math.round(b.paid*100),Math.round(b.discount*100),PRICES[b.plan],b.plan,b.coach?'carlinhos':'lucas')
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
  const exists=await env.DB.prepare("SELECT id FROM stage_entries WHERE date=? AND kind=? AND start_time=?").bind(b.date,b.kind,b.start).first();
  if(exists)return j({error:'Já existe uma aula deste tipo registrada nesta data e horário. Confira o diário.'},409);
  const id=crypto.randomUUID(),note=role==='admin'?'Lançado pelo administrador. '+String(b.note||''):String(b.note||'');
  await env.DB.prepare('INSERT INTO stage_entries(id,date,kind,grp,start_time,end_time,note,actor) VALUES(?,?,?,?,?,?,?,?)').bind(id,b.date,b.kind,nameOf(b.group),b.start,b.end,note,'carlinhos').run();
  return j({id},201);
 }
 const stageId=p.match(/^\/api\/stage\/([a-zA-Z0-9-]+)$/);
 if(stageId&&m==='DELETE'){await env.DB.prepare(role==='admin'?'DELETE FROM stage_entries WHERE id=?':'DELETE FROM stage_entries WHERE id=? AND actor=\'carlinhos\'').bind(stageId[1]).run();return j({ok:true});}
 if(stageId&&m==='PUT'){
  const b=await body(req),time=/^([01]\d|2[0-3]):[0-5]\d$/;
  if(!b||!valDate(b.date)||!['presenca','extra','falta','reposicao'].includes(b.kind)||!nameOf(b.group)||!time.test(b.start)||!time.test(b.end)||b.end<=b.start||String(b.note||'').length>500)return j({error:'Registro inválido'},400);
  await env.DB.prepare(role==='admin'?"UPDATE stage_entries SET date=?,kind=?,grp=?,start_time=?,end_time=?,note=? WHERE id=?":"UPDATE stage_entries SET date=?,kind=?,grp=?,start_time=?,end_time=?,note=? WHERE id=? AND actor='carlinhos'").bind(b.date,b.kind,nameOf(b.group),b.start,b.end,String(b.note||''),stageId[1]).run();return j({ok:true});
 }
 if(p==='/api/import'&&m==='POST'){
  const b=await body(req);
  if(!b||!Array.isArray(b.students)||b.students.length>500||!monthOk(b.month))return j({error:'Importação inválida'},400);
  const existing=(await env.DB.prepare("SELECT id,name FROM students").all()).results;
  const known=new Set(existing.map(s=>norm(s.name))),statements=[];
  let skipped=0;
  for(let i=0;i<b.students.length;i++){
   const s=b.students[i];
   if(!s||!nameOf(s.name)||nameOf(s.name).length>180||!hasPlan(s.plan)||typeof s.active!=='boolean'||!payment(s.paid))return j({error:'Linha inválida: '+(i+1)},400);
   const normalized=norm(s.name);
   if(known.has(normalized)){skipped++;continue;}
   known.add(normalized);
   const id=crypto.randomUUID();
   statements.push(env.DB.prepare('INSERT INTO students(id,name,plan,coach,active) VALUES(?,?,?,?,?)').bind(id,nameOf(s.name),s.plan,s.coach&&s.plan[0]==='K'?1:0,s.active?1:0));
   statements.push(env.DB.prepare('INSERT INTO monthly_records(student_id,month,included,paid_cents,discount_cents,plan_price_cents) VALUES(?,?,?,?,0,?)').bind(id,b.month,s.included===false?0:1,Math.round(s.paid*100),PRICES[s.plan]));
  }
  if(statements.length)await env.DB.batch(statements);
  return j({imported:b.students.length-skipped,skipped});
 }
 return j({error:'Rota não encontrada'},404);
}
export default {async fetch(req,env){try{if(new URL(req.url).pathname.startsWith('/api/'))return await api(req,env);return env.ASSETS.fetch(req);}catch(e){console.error('Erro no servidor',e);return j({error:'Erro interno. Operação não confirmada.'},500);}}};
