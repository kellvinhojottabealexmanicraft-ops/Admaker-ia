
require('dotenv').config();

const express = require('express');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const helmet = require('helmet');
const rl = require('express-rate-limit');
const cookie = require('cookie-parser');
const crypto = require('crypto');

const E = process.env;
const SECRET = E.JWT_SECRET;

if (!SECRET || SECRET.length < 32) {
  console.error('Defina JWT_SECRET (32+ caracteres) no Render.');
  process.exit(1);
}

const db = new Database('data.db');

db.exec(`
CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY,
  name TEXT,
  email TEXT UNIQUE,
  hash TEXT,
  plan TEXT DEFAULT 'free',
  role TEXT DEFAULT 'user',
  created TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS ads(
  id INTEGER PRIMARY KEY,
  user_id INTEGER,
  platform TEXT,
  title TEXT,
  input TEXT,
  output TEXT,
  image TEXT,
  fav INTEGER DEFAULT 0,
  created TEXT DEFAULT CURRENT_TIMESTAMP
);
`);

const PLANS = {
  free: { name: 'Grátis', limit: 5, price: 0 },
  basic: { name: 'Básico', limit: 50, price: 29 },
  pro: { name: 'Profissional', limit: 300, price: 79 },
  premium: { name: 'Premium', limit: 2000, price: 199 }
};

const PRICE = {
  basic: E.STRIPE_PRICE_BASIC,
  pro: E.STRIPE_PRICE_PRO,
  premium: E.STRIPE_PRICE_PREMIUM
};

const app = express();
app.set('trust proxy', 1);

app.use(helmet({ contentSecurityPolicy: false }));

// Webhook Stripe
app.post('/api/webhook', express.raw({ type: '*/*' }), (req, res) => {
  const sec = E.STRIPE_WEBHOOK_SECRET;
  if (!sec) return res.status(501).end();

  const h = Object.fromEntries(
    String(req.headers['stripe-signature'] || '')
      .split(',')
      .map(p => p.split('='))
  );

  const exp = crypto
    .createHmac('sha256', sec)
    .update(h.t + '.' + req.body)
    .digest('hex');

  if (
    !h.v1 ||
    h.v1.length !== exp.length ||
    !crypto.timingSafeEqual(Buffer.from(h.v1), Buffer.from(exp))
  ) {
    return res.status(400).end();
  }

  const ev = JSON.parse(req.body);

  if (ev.type === 'checkout.session.completed') {
    const m = ev.data.object.metadata || {};
    if (PLANS[m.plan]) {
      db.prepare('UPDATE users SET plan=? WHERE id=?')
        .run(m.plan, +m.user_id);
    }
  }

  res.json({ ok: true });
});

app.use(express.json({ limit: '100kb' }), cookie());
app.use(express.static('public'));

const sign = u => jwt.sign({ id: u.id }, SECRET, { expiresIn: '7d' });

const setC = (res, u) => res.cookie('t', sign(u), {
  httpOnly: true,
  sameSite: 'strict',
  secure: E.NODE_ENV === 'production',
  maxAge: 604800000
});

const pub = u => ({
  id: u.id,
  name: u.name,
  email: u.email,
  plan: u.plan,
  role: u.role
});

const auth = (req, res, next) => {
  try {
    const { id } = jwt.verify(req.cookies.t, SECRET);
    req.u = db.prepare('SELECT * FROM users WHERE id=?').get(id);
    if (!req.u) throw new Error('Usuário não encontrado');
    next();
  } catch {
    res.status(401).json({ error: 'Faça login.' });
  }
};

const admin = (req, res, next) =>
  req.u.role === 'admin'
    ? next()
    : res.status(403).json({ error: 'Acesso negado.' });

const S = (v, n) => String(v || '').trim().slice(0, n);

const lim = rl({
  windowMs: 900000,
  max: 30
});

// Cadastro
app.post('/api/register', lim, (req, res) => {
  const name = S(req.body.name, 80);
  const email = S(req.body.email, 120).toLowerCase();
  const pw = String(req.body.password || '');

  if (!name || !/^\S+@\S+\.\S+$/.test(email) || pw.length < 8) {
    return res.status(400).json({
      error: 'Dados inválidos (senha mín. 8 caracteres).'
    });
  }

  if (db.prepare('SELECT 1 FROM users WHERE email=?').get(email)) {
    return res.status(409).json({ error: 'E-mail já cadastrado.' });
  }

  const role =
    E.ADMIN_EMAIL && email === E.ADMIN_EMAIL.toLowerCase()
      ? 'admin'
      : 'user';

  const r = db.prepare(
    'INSERT INTO users(name,email,hash,role) VALUES(?,?,?,?)'
  ).run(name, email, bcrypt.hashSync(pw, 12), role);

  const u = db.prepare('SELECT * FROM users WHERE id=?')
    .get(r.lastInsertRowid);

  setC(res, u);
  res.json(pub(u));
});

// Login
app.post('/api/login', lim, (req, res) => {
  const u = db.prepare('SELECT * FROM users WHERE email=?')
    .get(S(req.body.email, 120).toLowerCase());

  if (!u || !bcrypt.compareSync(String(req.body.password || ''), u.hash)) {
    return res.status(401).json({
      error: 'E-mail ou senha incorretos.'
    });
  }

  setC(res, u);
  res.json(pub(u));
});

// Logout
app.post('/api/logout', (req, res) => {
  res.clearCookie('t').json({ ok: true });
});

// Dados do usuário
app.get('/api/me', auth, (req, res) => {
  const used = db.prepare(
    "SELECT count(*) c FROM ads WHERE user_id=? AND created>=date('now','start of month')"
  ).get(req.u.id).c;

  res.json({
    ...pub(req.u),
    used,
    limit: PLANS[req.u.plan].limit
  });
});

// Atualizar nome
app.put('/api/me', auth, (req, res) => {
  const n = S(req.body.name, 80);

  if (!n) {
    return res.status(400).json({ error: 'Nome inválido.' });
  }

  db.prepare('UPDATE users SET name=? WHERE id=?').run(n, req.u.id);
  res.json({ ok: true });
});

// Status das integrações
app.get('/api/status', (req, res) => {
  res.json({
    ai_text: !!E.GROQ_API_KEY,
    ai_image: true,
    payments: !!E.STRIPE_SECRET_KEY,
    plans: PLANS
  });
});

// Integrações
app.get('/api/integrations', auth, (req, res) => {
  res.json([
    {
      id: 'google',
      name: 'Google Ads / YouTube',
      status: 'pendente',
      note: 'Requer OAuth2 + Developer Token aprovado pelo Google.'
    },
    {
      id: 'meta',
      name: 'Meta Ads (Facebook/Instagram)',
      status: 'pendente',
      note: 'Requer app Meta aprovado (Marketing API).'
    },
    {
      id: 'tiktok',
      name: 'TikTok Ads',
      status: 'pendente',
      note: 'Requer TikTok for Business Marketing API.'
    }
  ]);
});

app.post('/api/integrations/:id/connect', auth, (req, res) => {
  res.status(501).json({
    error: 'Integração oficial ainda não implementada. Veja o README.'
  });
});

// ---- IA ----

const PLAT = [
  'Google Ads',
  'YouTube Ads',
  'Instagram Ads',
  'Facebook Ads',
  'TikTok Ads'
];

// Geração de textos com Groq
async function aiText(f) {
  if (!E.GROQ_API_KEY) {
    throw new Error('Configure GROQ_API_KEY no Render.');
  }

  const p = `Você é um redator publicitário sênior brasileiro.
Crie material para ${f.platform}.

Empresa: ${f.company}
Tipo de negócio: ${f.type}
Produto/serviço: ${f.product}
Público-alvo: ${f.audience}
Objetivo: ${f.goal}

Responda em português, SOMENTE com estas seções:
## Títulos (5)
## Descrições (3)
## Textos persuasivos (2, com CTA)
## Ideias de campanha (4)
## Roteiro de vídeo (15-30s)
## Prompt de imagem (1 parágrafo)`;

  const r = await fetch(
    'https://api.groq.com/openai/v1/chat/completions',
    {
      method: 'POST',
      headers: {
        'Authorization': 'Bearer ' + E.GROQ_API_KEY,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({
        model: 'openai/gpt-oss-120b',
        messages: [{ role: 'user', content: p }],
        max_tokens: 2000
      })
    }
  );

  const j = await r.json();

  if (!r.ok) {
    throw new Error(j.error?.message || 'Erro na API Groq');
  }

  return j.choices?.[0]?.message?.content || '';
}

// Geração de imagens com Pollinations
async function aiImage(f, desc) {
  const prompt =
    `Imagem publicitária profissional para ${f.platform}, ` +
    `sem texto escrito, boa iluminação e composição comercial: ${desc}`;

  const url =
    'https://image.pollinations.ai/prompt/' +
    encodeURIComponent(prompt) +
    '?width=1024&height=1024&nologo=true';

  const r = await fetch(url, {
    signal: AbortSignal.timeout(90000)
  });

  if (!r.ok) {
    throw new Error('Serviço de imagem indisponível. Tente novamente.');
  }

  const contentType = r.headers.get('content-type') || 'image/jpeg';

  if (!contentType.startsWith('image/')) {
    throw new Error('O serviço não retornou uma imagem válida.');
  }

  const image = Buffer.from(await r.arrayBuffer());

  if (!image.length) {
    throw new Error('A imagem retornada está vazia.');
  }

  return 'data:' + contentType + ';base64,' + image.toString('base64');
}

// Gerar anúncio
app.post('/api/generate', auth, rl({
  windowMs: 60000,
  max: 10
}), async (req, res) => {
  const b = req.body;

  const f = {
    company: S(b.company, 100),
    type: S(b.type, 100),
    product: S(b.product, 300),
    audience: S(b.audience, 200),
    goal: S(b.goal, 200),
    platform: S(b.platform, 30)
  };

  if (
    !PLAT.includes(f.platform) ||
    Object.values(f).some(v => !v)
  ) {
    return res.status(400).json({
      error: 'Preencha todos os campos.'
    });
  }

  if (!E.GROQ_API_KEY) {
    return res.status(503).json({
      pending: true,
      error: 'Integração Groq pendente: configure GROQ_API_KEY no Render.'
    });
  }

  const used = db.prepare(
    "SELECT count(*) c FROM ads WHERE user_id=? AND created>=date('now','start of month')"
  ).get(req.u.id).c;

  if (used >= PLANS[req.u.plan].limit) {
    return res.status(402).json({
      error: 'Limite do plano atingido. Faça upgrade.'
    });
  }

  try {
    const text = await aiText(f);
    let image = null;
    let imgNote = null;

    if (b.withImage) {
      try {
        const description =
          (text.split('## Prompt de imagem')[1] || f.product).slice(0, 900);

        image = await aiImage(f, description);
      } catch (e) {
        imgNote = e.message;
      }
    }

    const r = db.prepare(
      'INSERT INTO ads(user_id,platform,title,input,output,image) VALUES(?,?,?,?,?,?)'
    ).run(
      req.u.id,
      f.platform,
      f.company + ' — ' + f.product.slice(0, 50),
      JSON.stringify(f),
      text,
      image
    );

    res.json({
      id: r.lastInsertRowid,
      output: text,
      image,
      imgNote
    });
  } catch (e) {
    res.status(502).json({ error: e.message });
  }
});

// ---- Anúncios ----

const own = req =>
  db.prepare('SELECT * FROM ads WHERE id=? AND user_id=?')
    .get(+req.params.id, req.u.id);

app.get('/api/ads', auth, (req, res) => {
  res.json(
    db.prepare(
      'SELECT id,platform,title,output,image,fav,created FROM ads WHERE user_id=? AND (?=0 OR fav=1) ORDER BY id DESC LIMIT 200'
    ).all(req.u.id, req.query.fav ? 1 : 0)
  );
});

app.put('/api/ads/:id', auth, (req, res) => {
  if (!own(req)) return res.status(404).end();

  db.prepare('UPDATE ads SET output=?,title=? WHERE id=?')
    .run(
      S(req.body.output, 20000),
      S(req.body.title, 120),
      +req.params.id
    );

  res.json({ ok: true });
});

app.post('/api/ads/:id/fav', auth, (req, res) => {
  if (!own(req)) return res.status(404).end();

  db.prepare('UPDATE ads SET fav=1-fav WHERE id=?')
    .run(+req.params.id);

  res.json({ ok: true });
});

app.delete('/api/ads/:id', auth, (req, res) => {
  if (!own(req)) return res.status(404).end();

  db.prepare('DELETE FROM ads WHERE id=?').run(+req.params.id);
  res.json({ ok: true });
});

// ---- Pagamentos ----

app.post('/api/checkout', auth, async (req, res) => {
  const plan = req.body.plan;

  if (!Object.prototype.hasOwnProperty.call(PRICE, plan)) {
    return res.status(400).json({ error: 'Plano inválido.' });
  }

  if (!E.STRIPE_SECRET_KEY || !PRICE[plan]) {
    return res.status(501).json({
      pending: true,
      error: 'Gateway de pagamento pendente: configure as chaves Stripe no Render.'
    });
  }

  const base = E.BASE_URL || 'http://localhost:3000';

  const q = new URLSearchParams({
    mode: 'subscription',
    'line_items[0][price]': PRICE[plan],
    'line_items[0][quantity]': '1',
    success_url: base + '/?paid=1',
    cancel_url: base + '/',
    client_reference_id: String(req.u.id),
    customer_email: req.u.email,
    'metadata[user_id]': String(req.u.id),
    'metadata[plan]': plan
  });

  const r = await fetch(
    'https://api.stripe.com/v1/checkout/sessions',
    {
      method: 'POST',
      headers: {
        Authorization: 'Bearer ' + E.STRIPE_SECRET_KEY
      },
      body: q
    }
  );

  const j = await r.json();

  if (r.ok) {
    res.json({ url: j.url });
  } else {
    res.status(502).json({
      error: j.error?.message || 'Erro Stripe'
    });
  }
});

// ---- Admin ----

app.get('/api/admin/stats', auth, admin, (req, res) => {
  res.json({
    users: db.prepare('SELECT count(*) c FROM users').get().c,
    ads: db.prepare('SELECT count(*) c FROM ads').get().c,
    byPlan: db.prepare(
      'SELECT plan,count(*) c FROM users GROUP BY plan'
    ).all(),
    list: db.prepare(
      'SELECT id,name,email,plan,role,created FROM users ORDER BY id DESC LIMIT 100'
    ).all()
  });
});

app.put('/api/admin/users/:id', auth, admin, (req, res) => {
  if (!PLANS[req.body.plan]) return res.status(400).end();

  db.prepare('UPDATE users SET plan=? WHERE id=?')
    .run(req.body.plan, +req.params.id);

  res.json({ ok: true });
});

// Iniciar servidor
app.listen(E.PORT || 3000, () => {
  console.log('AdMaker AI em http://localhost:' + (E.PORT || 3000));
});
   
