/* Testes de segurança — Fase 1.
   Cobre: 2FA obrigatório, ações sensíveis, bloqueio de conta, bloqueio
   temporário do dono, validação financeira/centavos, permissões por campo,
   CSRF, regeneração de sessão e preservação de histórico.
   Roda contra o servidor real com banco temporário: npm test */
'use strict';

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { authenticator } = require('otplib');
const { startServer, Client } = require('./helpers');

let srv;
let owner; // { client, secret }

before(async () => {
  srv = await startServer();
  owner = await setupOwner();
});

after(async () => { await srv.stop(); });

function totp(secret) { return authenticator.generate(secret); }

/** Cria o dono e conclui o setup obrigatório de 2FA. */
async function setupOwner() {
  const c = new Client(srv.base);
  const r = await c.post('/api/setup', { username: 'dono', password: 'senha123' });
  assert.equal(r.status, 200, JSON.stringify(r));
  assert.equal(r.data.requireTotpSetup, true);
  const s = await c.post('/api/auth/totp/setup', {});
  assert.equal(s.status, 200, JSON.stringify(s));
  const ok = await c.post('/api/auth/totp/confirm', { code: totp(s.data.secret) });
  assert.equal(ok.status, 200, JSON.stringify(ok));
  assert.ok(ok.data.user);
  return { client: c, secret: s.data.secret };
}

/** Login completo (com 2FA quando houver) e devolve o cliente logado. */
async function loginAs(username, password, secret) {
  const c = new Client(srv.base);
  const r = await c.post('/api/auth/login', { username, password });
  assert.equal(r.status, 200, JSON.stringify(r));
  if (r.data.requireTotpSetup) {
    const s = await c.post('/api/auth/totp/setup', {});
    assert.equal(s.status, 200, JSON.stringify(s));
    const ok = await c.post('/api/auth/totp/confirm', { code: totp(s.data.secret) });
    assert.equal(ok.status, 200, JSON.stringify(ok));
    return { client: c, secret: s.data.secret };
  }
  if (r.data.require2fa) {
    assert.ok(secret, '2FA exigido mas sem segredo para gerar o código');
    const ok = await c.post('/api/auth/2fa', { code: totp(secret) });
    assert.equal(ok.status, 200, JSON.stringify(ok));
    return { client: c, secret };
  }
  return { client: c, secret: null };
}

async function createUser(username, password, role) {
  const r = await owner.client.post('/api/users', {
    username, password, role, totpCode: totp(owner.secret),
  });
  assert.equal(r.status, 201, JSON.stringify(r));
  return r.data;
}

test('2FA obrigatório: Admin sem 2FA não entra nem faz ação sensível', async () => {
  const admin2 = await createUser('admin2', 'senha123', 'Administrador');
  assert.ok(admin2.id);

  const c = new Client(srv.base);
  const login = await c.post('/api/auth/login', { username: 'admin2', password: 'senha123' });
  assert.equal(login.status, 200);
  assert.equal(login.data.requireTotpSetup, true);
  assert.equal(login.data.user, undefined);

  // Sessão limitada: sem acesso a rotas autenticadas.
  const me = await c.get('/api/auth/me');
  assert.equal(me.status, 401);
  const users = await c.get('/api/users');
  assert.ok([401, 403].includes(users.status), `esperava 401/403, veio ${users.status}`);

  // Conclui o setup de 2FA e passa a entrar com 2FA.
  const s = await c.post('/api/auth/totp/setup', {});
  assert.equal(s.status, 200);
  const ok = await c.post('/api/auth/totp/confirm', { code: totp(s.data.secret) });
  assert.equal(ok.status, 200);
  assert.ok(ok.data.user);
  const login2 = await c.post('/api/auth/login', { username: 'admin2', password: 'senha123' });
  assert.equal(login2.status, 200);
  assert.equal(login2.data.require2fa, true);
});

test('ação sensível sem código 2FA é recusada; com código é aceita', async () => {
  const sem = await owner.client.post('/api/users', { username: 'sem2fa', password: 'senha123', role: 'Atendente' });
  assert.equal(sem.status, 403);
  const com = await owner.client.post('/api/users', {
    username: 'com2fa', password: 'senha123', role: 'Atendente', totpCode: totp(owner.secret),
  });
  assert.equal(com.status, 201);
});

test('bloqueio após 5 senhas erradas e desbloqueio só pelo dono', async () => {
  const at = await createUser('at1', 'senha123', 'Atendente');
  const c = new Client(srv.base);
  for (let i = 1; i <= 4; i++) {
    const r = await c.post('/api/auth/login', { username: 'at1', password: 'errada' });
    assert.equal(r.status, 401, `tentativa ${i}`);
  }
  const quinta = await c.post('/api/auth/login', { username: 'at1', password: 'errada' });
  assert.equal(quinta.status, 403);
  assert.match(quinta.data.error, /bloqueada/);
  const certa = await c.post('/api/auth/login', { username: 'at1', password: 'senha123' });
  assert.equal(certa.status, 403);

  const unlocked = await owner.client.post(`/api/users/${at.id}/unlock`, {
    password: 'senha123', totpCode: totp(owner.secret),
  });
  assert.equal(unlocked.status, 200, JSON.stringify(unlocked));
  const { client } = await loginAs('at1', 'senha123');
  const me = await client.get('/api/auth/me');
  assert.equal(me.status, 200);
  assert.equal(me.data.user.username, 'at1');
});

test('financeiro rejeita valores inválidos e trabalha em centavos', async () => {
  const bad = [
    { type: 'receita', description: 'negativo', amount: -50 },
    { type: 'receita', description: 'zero', amount: 0 },
    { type: 'receita', description: 'três casas', amount: 10.999 },
    { type: 'receita', description: 'texto', amount: 'abc' },
    { type: 'receita', description: 'string negativa', amount: '-5' },
  ];
  for (const b of bad) {
    const r = await owner.client.post('/api/finance', b);
    assert.equal(r.status, 400, `${b.description}: ${JSON.stringify(r)}`);
  }
  const ok = await owner.client.post('/api/finance', { type: 'receita', description: 'Venda teste', amount: 99.9 });
  assert.equal(ok.status, 201, JSON.stringify(ok));
  assert.equal(ok.data.amount, 99.9);
  const fin = await owner.client.get('/api/finance');
  assert.equal(fin.status, 200);
  assert.equal(fin.data.totals.receitasAReceber, 99.9);

  // Cliente com valor mensal negativo é recusado; válido gera 12 parcelas.
  const neg = await owner.client.post('/api/clients', { name: 'Negativo', plan: 'Fibra', monthly_value: -10 });
  assert.equal(neg.status, 400);
  const cli = await owner.client.post('/api/clients', { name: 'Cliente Centavos', plan: 'Fibra 300MB', monthly_value: 99.9 });
  assert.equal(cli.status, 201, JSON.stringify(cli));
  const det = await owner.client.get(`/api/clients/${cli.data.id}`);
  assert.equal(det.status, 200);
  assert.equal(det.data.installments.length, 12);
  assert.ok(det.data.installments.every((i) => i.amount === 99.9));
  assert.equal(det.data.monthly_value, 99.9);
});

test('técnico só altera status e notas das próprias ordens', async () => {
  const tec1 = await createUser('tec1', 'senha123', 'Técnico');
  const tec2 = await createUser('tec2', 'senha123', 'Técnico');
  assert.ok(tec1.id && tec2.id);

  const cli = await owner.client.post('/api/clients', { name: 'Cliente Campo' });
  assert.equal(cli.status, 201);
  const o1 = await owner.client.post('/api/field', {
    client_id: cli.data.id, title: 'Instalação A', technician: 'tec1', scheduled_date: '2026-12-15',
  });
  assert.equal(o1.status, 201, JSON.stringify(o1));
  const o2 = await owner.client.post('/api/field', {
    client_id: cli.data.id, title: 'Instalação B', technician: 'tec2', scheduled_date: '2026-12-15',
  });
  assert.equal(o2.status, 201, JSON.stringify(o2));

  const { client: t1 } = await loginAs('tec1', 'senha123');
  // Campo proibido junto com status válido -> recusado e nada muda.
  const forb = await t1.put(`/api/field/${o1.data.id}`, { status: 'Execução', technician: 'tec2', address: 'Rua X' });
  assert.equal(forb.status, 403);
  const after = await t1.get('/api/field');
  const mine = after.data.find((o) => o.id === o1.data.id);
  assert.equal(mine.status, 'Agendada');
  assert.equal(mine.technician, 'tec1');

  // Só status + notas: aceito.
  const ok = await t1.put(`/api/field/${o1.data.id}`, { status: 'Execução', notes: 'a caminho' });
  assert.equal(ok.status, 200, JSON.stringify(ok));
  assert.equal(ok.data.status, 'Execução');
  assert.equal(ok.data.technician, 'tec1');

  // Ordem de outro técnico: recusado.
  const other = await t1.put(`/api/field/${o2.data.id}`, { status: 'Execução' });
  assert.equal(other.status, 403);
});

test('CSRF: mutação sem token é recusada; com token funciona', async () => {
  const cookies = owner.client.cookieHeader();
  const sem = await fetch(srv.base + '/api/tickets', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Cookie: cookies },
    body: JSON.stringify({ title: 'Sem CSRF' }),
  });
  assert.equal(sem.status, 403);
  const data = await sem.json();
  assert.match(data.error, /CSRF/);

  const com = await owner.client.post('/api/tickets', { title: 'Com CSRF' });
  assert.equal(com.status, 201, JSON.stringify(com));
});

test('sessão é regenerada após login com 2FA', async () => {
  const c = new Client(srv.base);
  const login = await c.post('/api/auth/login', { username: 'dono', password: 'senha123' });
  assert.equal(login.status, 200);
  assert.equal(login.data.require2fa, true);
  const sidAntes = c.cookies['connect.sid'];
  assert.ok(sidAntes, 'sessão pendente de 2FA deveria existir');
  const ok = await c.post('/api/auth/2fa', { code: totp(owner.secret) });
  assert.equal(ok.status, 200, JSON.stringify(ok));
  const sidDepois = c.cookies['connect.sid'];
  assert.ok(sidDepois);
  assert.notEqual(sidDepois, sidAntes, 'o id de sessão deve mudar após o login');
});

test('exclusão de cliente com vínculos é bloqueada (preserva histórico)', async () => {
  const cli = await owner.client.post('/api/clients', { name: 'Com Vínculo', plan: 'Fibra', monthly_value: 50 });
  assert.equal(cli.status, 201);
  const del = await owner.client.del(`/api/clients/${cli.data.id}`);
  assert.equal(del.status, 409);
  assert.match(del.data.error, /Inativo|Suspenso/);

  const livre = await owner.client.post('/api/clients', { name: 'Sem Vínculo' });
  assert.equal(livre.status, 201);
  const del2 = await owner.client.del(`/api/clients/${livre.data.id}`);
  assert.equal(del2.status, 200);
});

test('atendente não altera plano nem valor mensal', async () => {
  await createUser('at2', 'senha123', 'Atendente');
  const { client: at } = await loginAs('at2', 'senha123');
  const cli = await at.post('/api/clients', { name: 'Cliente Atendente' });
  assert.equal(cli.status, 201, JSON.stringify(cli));
  const valor = await at.put(`/api/clients/${cli.data.id}`, { monthly_value: 50 });
  assert.equal(valor.status, 403);
  const plano = await at.put(`/api/clients/${cli.data.id}`, { plan: 'Fibra' });
  assert.equal(plano.status, 403);
  const nome = await at.put(`/api/clients/${cli.data.id}`, { name: 'Cliente Renomeado' });
  assert.equal(nome.status, 200, JSON.stringify(nome));
  assert.equal(nome.data.name, 'Cliente Renomeado');
});

test('dono tem bloqueio temporário escalonado, não permanente', async () => {
  const c = new Client(srv.base);
  for (let i = 1; i <= 4; i++) {
    const r = await c.post('/api/auth/login', { username: 'dono', password: 'errada' });
    assert.equal(r.status, 401, `tentativa ${i}`);
  }
  const quinta = await c.post('/api/auth/login', { username: 'dono', password: 'errada' });
  assert.equal(quinta.status, 403);
  assert.match(quinta.data.error, /temporariamente/);
  // Após o bloqueio temporário (2s em teste), o login volta a funcionar.
  await new Promise((r) => setTimeout(r, 2600));
  const login = await c.post('/api/auth/login', { username: 'dono', password: 'senha123' });
  assert.equal(login.status, 200, JSON.stringify(login));
  assert.equal(login.data.require2fa, true);
});
