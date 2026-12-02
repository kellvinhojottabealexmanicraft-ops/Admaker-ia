# AdMaker AI (MVP)
Node.js + Express + SQLite. Login com cookie httpOnly, senhas com bcrypt, rate limit, Helmet.

## Executar
1. Instale Node 18+.
2. `npm install`
3. `cp .env.example .env` e preencha `JWT_SECRET` (32+ chars aleatórios) e `ADMIN_EMAIL`.
4. `npm start` → http://localhost:3000
5. Cadastre-se com o e-mail de ADMIN_EMAIL para ver a aba Admin.

## Conectar APIs (somente no .env, nunca no código)
- **Texto**: `ANTHROPIC_API_KEY` (console.anthropic.com). Sem a chave, o app mostra "integração pendente".
- **Imagem**: `OPENAI_API_KEY` (platform.openai.com). Sem a chave, imagens ficam "pendentes".
- **Pagamentos (Stripe)**: crie 3 produtos recorrentes (Básico/Pro/Premium), copie os Price IDs para `STRIPE_PRICE_*`, coloque `STRIPE_SECRET_KEY`, e crie um webhook apontando para `SEU_DOMINIO/api/webhook` (evento `checkout.session.completed`), copiando o segredo para `STRIPE_WEBHOOK_SECRET`. Ajuste preços/limites em `PLANS` no server.js.
- **Google / Meta / TikTok Ads**: endpoints em `/api/integrations` já existem como "pendente". Falta implementar OAuth e solicitar aprovação de developer token/app em cada plataforma (processo oficial e demorado).

## Antes de ir para produção
HTTPS, `NODE_ENV=production`, backups do data.db (ou migrar para Postgres), remover `unsafe-inline` da CSP movendo o script para arquivo, termos de uso/LGPD, cancelamento de assinatura (webhook de `customer.subscription.deleted`).
