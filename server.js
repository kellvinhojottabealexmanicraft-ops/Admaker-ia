require('dotenv').config();
const express=require('express'),Database=require('better-sqlite3'),bcrypt=require('bcryptjs'),jwt=require('jsonwebtoken'),
helmet=require('helmet'),rl=require('express-rate-limit'),cookie=require('cookie-parser'),crypto=require('crypto');
const E=process.env,SECRET=E.JWT_SECRET;
if(!SECRET||SECRET.length<32){console.error('Defina JWT_SECRET (32+ caracteres) no .env');process.exit(1)}
const db=new Database('data.db');
db.exec(`create table if not exists users(id integer primary key,name text,email text unique,hash text,plan text default 'free',role text default 'user',created text default current_timestamp);
create table if not exists ads(id integer primary key,user_id integer,platform text,title text,input text,output text,image text,fav integer default 0,created text default current_timestamp);`);
const PLANS={free:{name:'Grátis',limit:5,price:0},basic:{name:'Básico',limit:50,price:29},pro:{name:'Profissional',limit:300,price:79},premium:{name:'Premium',limit:2000,price:199}};
const PRICE={basic:E.STRIPE_PRICE_BASIC,pro:E.STRIPE_PRICE_PRO,premium:E.STRIPE_PRICE_PREMIUM};
const app=express();app.set('trust proxy',1);
app.use(helmet({contentSecurityPolicy:{directives:{defaultSrc:["'self'"],imgSrc:["'self'","data:"],styleSrc:["'self'","'unsafe-inline'"],scriptSrc:["'self'","'unsafe-inline'"]}}}));
// Webhook Stripe (corpo bruto, antes do express.json)
app.post('/api/webhook',express.raw({type:'*/*'}),(req,res)=>{
 const sec=E.STRIPE_WEBHOOK_SECRET;if(!sec)return res.status(501).end();
 const h=Object.fromEntries(String(req.headers['stripe-signature']||'').split(',').map(p=>p.split('=')));
 const exp=crypto.createHmac('sha256',sec).update(h.t+'.'+req.body).digest('hex');
 if(!h.v1||h.v1.length!==exp.length||!crypto.timingSafeEqual(Buffer.from(h.v1),Buffer.from(exp)))return res.status(400).end();
 const ev=JSON.parse(req.body);
 if(ev.type==='checkout.session.completed'){const m=ev.data.object.metadata||{};if(PLANS[m.plan])db.prepare('update users set plan=? where id=?').run(m.plan,+m.user_id)}
 res.json({ok:true})});
app.use(express.json({limit:'100kb'}),cookie());
app.use(express.static('public'));
const sign=u=>jwt.sign({id:u.id},SECRET,{expiresIn:'7d'});
const setC=(res,u)=>res.cookie('t',sign(u),{httpOnly:true,sameSite:'strict',secure:E.NODE_ENV==='production',maxAge:6048e5});
const pub=u=>({id:u.id,name:u.name,email:u.email,plan:u.plan,role:u.role});
const auth=(req,res,next)=>{try{const{id}=jwt.verify(req.cookies.t,SECRET);req.u=db.prepare('select * from users where id=?').get(id);if(!req.u)throw 0;next()}catch{res.status(401).json({error:'Faça login.'})}};
const admin=(req,res,next)=>req.u.role==='admin'?next():res.status(403).json({error:'Acesso negado.'});
const S=(v,n)=>String(v||'').trim().slice(0,n);
const lim=rl({windowMs:9e5,max:30});
app.post('/api/register',lim,(req,res)=>{
 const name=S(req.body.name,80),email=S(req.body.email,120).toLowerCase(),pw=String(req.body.password||'');
 if(!name||!/^\S+@\S+\.\S+$/.test(email)||pw.length<8)return res.status(400).json({error:'Dados inválidos (senha mín. 8 caracteres).'});
 if(db.prepare('select 1 from users where email=?').get(email))return res.status(409).json({error:'E-mail já cadastrado.'});
 const role=E.ADMIN_EMAIL&&email===E.ADMIN_EMAIL.toLowerCase()?'admin':'user';
 const r=db.prepare('insert into users(name,email,hash,role) values(?,?,?,?)').run(name,email,bcrypt.hashSync(pw,12),role);
 const u=db.prepare('select * from users where id=?').get(r.lastInsertRowid);setC(res,u);res.json(pub(u))});
app.post('/api/login',lim,(req,res)=>{
 const u=db.prepare('select * from users where email=?').get(S(req.body.email,120).toLowerCase());
 if(!u||!bcrypt.compareSync(String(req.body.password||''),u.hash))return res.status(401).json({error:'E-mail ou senha incorretos.'});
 setC(res,u);res.json(pub(u))});
app.post('/api/logout',(req,res)=>res.clearCookie('t').json({ok:true}));
app.get('/api/me',auth,(req,res)=>{
 const used=db.prepare("select count(*) c from ads where user_id=? and created>=date('now','start of month')").get(req.u.id).c;
 res.json({...pub(req.u),used,limit:PLANS[req.u.plan].limit})});
app.put('/api/me',auth,(req,res)=>{const n=S(req.body.name,80);if(!n)return res.status(400).json({error:'Nome inválido.'});db.prepare('update users set name=? where id=?').run(n,req.u.id);res.json({ok:true})});
app.get('/api/status',(req,res)=>res.json({ai_text:!!E.ANTHROPIC_API_KEY,ai_image:!!E.OPENAI_API_KEY,payments:!!E.STRIPE_SECRET_KEY,plans:PLANS}));
app.get('/api/integrations',auth,(req,res)=>res.json([
 {id:'google',name:'Google Ads / YouTube',status:'pendente',note:'Requer OAuth2 + Developer Token aprovado pelo Google.'},
 {id:'meta',name:'Meta Ads (Facebook/Instagram)',status:'pendente',note:'Requer app Meta aprovado (Marketing API).'},
 {id:'tiktok',name:'TikTok Ads',status:'pendente',note:'Requer TikTok for Business Marketing API.'}]));
app.post('/api/integrations/:id/connect',auth,(req,res)=>res.status(501).json({error:'Integração oficial ainda não implementada. Veja o README.'}));
// ---- IA ----
const PLAT=['Google Ads','YouTube Ads','Instagram Ads','Facebook Ads','TikTok Ads'];
async function aiText(f){
 const p=`Você é um redator publicitário sênior brasileiro. Crie material para ${f.platform}.
Empresa: ${f.company}\nTipo de negócio: ${f.type}\nProduto/serviço: ${f.product}\nPúblico-alvo: ${f.audience}\nObjetivo: ${f.goal}
Responda em português, SOMENTE com estas seções (use exatamente estes títulos):
## Títulos (5, respeitando limites de caracteres da plataforma)
## Descrições (3)
## Textos persuasivos (2, com CTA)
## Ideias de campanha (4)
## Roteiro de vídeo (cena a cena, 15-30s)
## Prompt de imagem (1 parágrafo descrevendo a imagem ideal do anúncio)`;
 const r=await fetch('https://api.anthropic.com/v1/messages',{method:'POST',headers:{'x-api-key':E.ANTHROPIC_API_KEY,'anthropic-version':'2023-06-01','content-type':'application/json'},
  body:JSON.stringify({model:E.ANTHROPIC_MODEL||'claude-sonnet-4-6',max_tokens:2000,messages:[{role:'user',content:p}]})});
 const j=await r.json();if(!r.ok)throw new Error(j.error?.message||'Erro na API de texto');return j.content.map(c=>c.text||'').join('')}
async function aiImage(f,desc){
 const r=await fetch('https://api.openai.com/v1/images/generations',{method:'POST',headers:{Authorization:'Bearer '+E.OPENAI_API_KEY,'content-type':'application/json'},
  body:JSON.stringify({model:E.OPENAI_IMAGE_MODEL||'gpt-image-1',prompt:`Imagem publicitária para ${f.platform}, sem texto escrito: ${desc}`,size:'1024x1024'})});
 const j=await r.json();if(!r.ok)throw new Error(j.error?.message||'Erro na API de imagem');return 'data:image/png;base64,'+j.data[0].b64_json}
app.post('/api/generate',auth,rl({windowMs:6e4,max:10}),async(req,res)=>{
 const b=req.body,f={company:S(b.company,100),type:S(b.type,100),product:S(b.product,300),audience:S(b.audience,200),goal:S(b.goal,200),platform:S(b.platform,30)};
 if(!PLAT.includes(f.platform)||Object.values(f).some(v=>!v))return res.status(400).json({error:'Preencha todos os campos.'});
 if(!E.ANTHROPIC_API_KEY)return res.status(503).json({pending:true,error:'Integração de IA pendente: configure ANTHROPIC_API_KEY no .env.'});
 const used=db.prepare("select count(*) c from ads where user_id=? and created>=date('now','start of month')").get(req.u.id).c;
 if(used>=PLANS[req.u.plan].limit)return res.status(402).json({error:'Limite do plano atingido. Faça upgrade.'});
 try{const text=await aiText(f);let image=null,imgNote=null;
  if(b.withImage){if(!E.OPENAI_API_KEY)imgNote='Imagem pendente: configure OPENAI_API_KEY.';
   else try{image=await aiImage(f,(text.split('## Prompt de imagem')[1]||f.product).slice(0,900))}catch(e){imgNote=e.message}}
  const r=db.prepare('insert into ads(user_id,platform,title,input,output,image) values(?,?,?,?,?,?)').run(req.u.id,f.platform,f.company+' — '+f.product.slice(0,50),JSON.stringify(f),text,image);
  res.json({id:r.lastInsertRowid,output:text,image,imgNote})}catch(e){res.status(502).json({error:e.message})}});
// ---- Anúncios ----
const own=(req)=>db.prepare('select * from ads where id=? and user_id=?').get(+req.params.id,req.u.id);
app.get('/api/ads',auth,(req,res)=>res.json(db.prepare('select id,platform,title,output,image,fav,created from ads where user_id=? and (?=0 or fav=1) order by id desc limit 200').all(req.u.id,req.query.fav?1:0)));
app.put('/api/ads/:id',auth,(req,res)=>{if(!own(req))return res.status(404).end();db.prepare('update ads set output=?,title=? where id=?').run(S(req.body.output,20000),S(req.body.title,120),+req.params.id);res.json({ok:true})});
app.post('/api/ads/:id/fav',auth,(req,res)=>{if(!own(req))return res.status(404).end();db.prepare('update ads set fav=1-fav where id=?').run(+req.params.id);res.json({ok:true})});
app.delete('/api/ads/:id',auth,(req,res)=>{if(!own(req))return res.status(404).end();db.prepare('delete from ads where id=?').run(+req.params.id);res.json({ok:true})});
// ---- Pagamentos ----
app.post('/api/checkout',auth,async(req,res)=>{
 const plan=req.body.plan;if(!PRICE.hasOwnProperty(plan))return res.status(400).json({error:'Plano inválido.'});
 if(!E.STRIPE_SECRET_KEY||!PRICE[plan])return res.status(501).json({pending:true,error:'Gateway de pagamento pendente: configure as chaves Stripe no .env.'});
 const base=E.BASE_URL||'http://localhost:3000';
 const q=new URLSearchParams({mode:'subscription','line_items[0][price]':PRICE[plan],'line_items[0][quantity]':'1',success_url:base+'/?paid=1',cancel_url:base+'/',client_reference_id:String(req.u.id),customer_email:req.u.email,'metadata[user_id]':String(req.u.id),'metadata[plan]':plan});
 const r=await fetch('https://api.stripe.com/v1/checkout/sessions',{method:'POST',headers:{Authorization:'Bearer '+E.STRIPE_SECRET_KEY},body:q});
 const j=await r.json();r.ok?res.json({url:j.url}):res.status(502).json({error:j.error?.message||'Erro Stripe'})});
// ---- Admin ----
app.get('/api/admin/stats',auth,admin,(req,res)=>res.json({users:db.prepare('select count(*) c from users').get().c,ads:db.prepare('select count(*) c from ads').get().c,byPlan:db.prepare('select plan,count(*) c from users group by plan').all(),list:db.prepare('select id,name,email,plan,role,created from users order by id desc limit 100').all()}));
app.put('/api/admin/users/:id',auth,admin,(req,res)=>{if(!PLANS[req.body.plan])return res.status(400).end();db.prepare('update users set plan=? where id=?').run(req.body.plan,+req.params.id);res.json({ok:true})});
app.listen(E.PORT||3000,()=>console.log('AdMaker AI em http://localhost:'+(E.PORT||3000)));
