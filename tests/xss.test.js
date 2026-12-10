/* Teste de regressão do XSS em <select> + confiabilidade do IP na auditoria.
   - O XSS é testado com comportamento real de navegador (jsdom): o HTML
     gerado por selectField() com um nome malicioso é renderizado e o
     navegador não pode criar nenhum elemento a partir dele.
   - O IP da auditoria é testado com X-Forwarded-For forjado: o registro
     precisa trazer o IP real do socket, nunca o cabeçalho forjado. */
'use strict';

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { JSDOM } = require('jsdom');
const { authenticator } = require('otplib');
const { startServer, Client } = require('./helpers');

let srv;
let owner;
let ownerSecret;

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
  ownerSecret = s.data.secret;
});

after(async () => { await srv.stop(); });

/** Extrai as funções esc() e selectField() reais do app.js servido. */
function loadFrontendFns() {
  const appJs = fs.readFileSync(path.join(__dirname, '..', 'public', 'app.js'), 'utf8');
  const escLine = appJs.split('\n').find((l) => l.trim().startsWith('const esc ='));
  const selLine = appJs.split('\n').find((l) => l.trim().startsWith('const selectField'));
  assert.ok(escLine, 'esc() não encontrada em app.js');
  assert.ok(selLine, 'selectField() não encontrada em app.js');
  return new Function(`${escLine}\n${selLine}\nreturn { esc, selectField };`)();
}

test('XSS (navegador de verdade): nome malicioso vira texto, não elemento HTML', async () => {
  const evil = '<img src=x onerror=alert(1)>';
  const cli = await owner.post('/api/clients', { name: `Cliente ${evil}` });
  assert.equal(cli.status, 201, JSON.stringify(cli));
  assert.ok(cli.data.name.includes(evil), 'o nome é guardado como dado, sem alteração');

  const { selectField } = loadFrontendFns();
  const html = selectField('Cliente', 'client_id', ['', `1 - Cliente ${evil}`]);
  const dom = new JSDOM(`<!DOCTYPE html><body>${html}</body>`);
  const doc = dom.window.document;
  const options = doc.querySelectorAll('option');
  assert.equal(options.length, 2);
  // O texto da opção é o nome literal — o navegador não interpretou o HTML.
  assert.equal(options[1].textContent, `1 - Cliente ${evil}`);
  // Nenhum elemento foi criado a partir da string maliciosa.
  assert.equal(doc.querySelector('img'), null);
  assert.equal(doc.querySelector('script'), null);
  // O HTML serializado mostra as entidades escapadas.
  assert.ok(doc.querySelector('select').innerHTML.includes('&lt;img'));
});

test('auditoria registra o IP real do socket, não o X-Forwarded-For forjado', async () => {
  // Cliente novo só para buscar o token CSRF (sem sessão).
  const anon = new Client(srv.base);
  await anon.fetchCsrf();
  const res = await fetch(srv.base + '/api/auth/login', {
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      Cookie: anon.cookieHeader(),
      'X-CSRF-Token': anon.csrf,
      'X-Forwarded-For': '1.2.3.4',
    },
    body: JSON.stringify({ username: 'dono', password: 'errada' }),
  });
  assert.ok([401, 403].includes(res.status), `status inesperado: ${res.status}`);

  const audit = await owner.get('/api/audit?limit=10');
  assert.equal(audit.status, 200);
  const entry = audit.data.find((e) => e.action === 'login_falhou');
  assert.ok(entry, 'esperava um registro de login_falhou na auditoria');
  assert.ok(!entry.ip.includes('1.2.3.4'), `IP forjado não pode aparecer na auditoria: ${entry.ip}`);
  assert.ok(entry.ip.includes('127.0.0.1'), `o IP registrado deveria ser o do socket (127.0.0.1), veio: ${entry.ip}`);
});

test('servidor envia headers de segurança anti-XSS/clickjacking', async () => {
  const res = await fetch(srv.base + '/api/status');
  assert.equal(res.status, 200);
  assert.equal(res.headers.get('x-content-type-options'), 'nosniff');
  assert.equal(res.headers.get('x-frame-options'), 'DENY');
  assert.ok(res.headers.get('referrer-policy'));
  assert.equal(res.headers.get('x-powered-by'), null);
});
