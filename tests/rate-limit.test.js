/* Teste de rate limiting por IP no login.
   Arquivo separado porque o bloqueio por IP afetaria os outros testes. */
'use strict';

const { test, before, after } = require('node:test');
const assert = require('node:assert/strict');
const { startServer, Client } = require('./helpers');

let srv;
before(async () => { srv = await startServer(); });
after(async () => { await srv.stop(); });

test('login: após 10 falhas o IP é bloqueado temporariamente (429)', async () => {
  const c = new Client(srv.base);
  let saw429 = false;
  for (let i = 0; i < 12; i++) {
    const r = await c.post('/api/auth/login', { username: 'inexistente', password: 'x' });
    if (r.status === 429) { saw429 = true; break; }
    assert.ok([401, 403].includes(r.status), `tentativa ${i + 1}: ${r.status}`);
  }
  assert.ok(saw429, 'esperava um 429 após 10 falhas de login');
});
