/* Teste de regressão do XSS em <select>: nomes de clientes (dados vindos
   do banco) não podem virar HTML na tela. A correção é escapar o texto das
   <option> em selectField (public/app.js) + headers de segurança no servidor. */
'use strict';

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { authenticator } = require('otplib');
const { startServer, Client } = require('./helpers');

let srv;
let owner;

before(async () => {
  srv = await startServer();
  const c = new Client(srv.base);
  const r = await c.post('/api/setup', { username: 'dono', password: 'senha123' });
  assert.equal(r.status, 200, JSON.stringify(r));
  const s = await c.post('/api/auth/totp/setup', {});
  assert.equal(s.status, 200, JSON.stringify(s));
  const ok = await c.post('/api/auth/totp/confirm', { code: authenticator.generate(s.data.secret) });
  assert.equal(ok.status, 200, JSON.stringify(ok));
  owner = c;
});

after(async () => { await srv.stop(); });

test('nome malicioso de cliente é dado, não HTML: selectField escapa as opções', async () => {
  const evil = '<img src=x onerror=alert(1)>';
  const cli = await owner.post('/api/clients', { name: `Cliente ${evil}` });
  assert.equal(cli.status, 201, JSON.stringify(cli));
  assert.ok(cli.data.name.includes(evil), 'o nome é guardado como dado, sem alteração');

  // O frontend servido precisa escapar o texto das <option>.
  const appJs = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
  const selectLine = appJs.split('\n').find((l) => l.includes('const selectField'));
  assert.ok(selectLine, 'selectField não encontrada em app.js');
  assert.ok(selectLine.includes('${esc(o)}'), 'o texto da <option> precisa passar por esc()');
  assert.ok(!selectLine.includes('>${o}<'), 'texto da <option> sem escape encontrado');
});

test('servidor envia headers de segurança anti-XSS/clickjacking', async () => {
  const res = await fetch(srv.base + '/api/status');
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(res.headers.get('x-frame-options'), 'DENY');
  assert.ok(res.headers.get('referrer-policy'));
  assert.equal(res.headers.get('x-powered-by'), null);
});
