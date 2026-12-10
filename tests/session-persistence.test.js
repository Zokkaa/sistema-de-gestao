/* Teste de persistência de sessão: a sessão sobrevive ao reinício do
   servidor, porque as sessões ficam no SQLite (não no MemoryStore). */
'use strict';

const { test } = require('node:test');
const assert = require('node:assert/strict');
const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { authenticator } = require('otplib');
const { Client } = require('./helpers');

const ROOT = path.join(__dirname, '..');

async function startOn(port, dbPath) {
  const child = spawn(process.execPath, ['server.js'], {
    cwd: ROOT,
    env: { ...process.env, PORT: String(port), DB_PATH: dbPath, SESSION_SECRET: 'segredo-de-teste-fase1' },
    stdio: 'ignore',
  });
  const base = `http://127.0.0.1:${port}`;
  const deadline = Date.now() + 10000;
  while (Date.now() < deadline) {
    try {
      const r = await fetch(base + '/api/status');
      if (r.ok) break;
    } catch { /* ainda subindo */ }
    await new Promise((r) => setTimeout(r, 100));
  }
  return {
    base,
    stop: async () => {
      child.kill();
      await new Promise((r) => setTimeout(r, 200));
    },
  };
}

test('sessão persiste após reiniciar o servidor', async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-persist-'));
  const dbPath = path.join(dir, 'test.db');
  const port = 31400 + Math.floor(Math.random() * 400);
  try {
    const s1 = await startOn(port, dbPath);
    const c = new Client(s1.base);
    const setup = await c.post('/api/setup', { username: 'dono', password: 'senha123' });
    assert.equal(setup.status, 200, JSON.stringify(setup));
    const s = await c.post('/api/auth/totp/setup', {});
    assert.equal(s.status, 200, JSON.stringify(s));
    const ok = await c.post('/api/auth/totp/confirm', { code: authenticator.generate(s.data.secret) });
    assert.equal(ok.status, 200, JSON.stringify(ok));

    const me1 = await c.get('/api/auth/me');
    assert.equal(me1.status, 200);

    await s1.stop();
    const s2 = await startOn(port, dbPath);
    try {
      const me2 = await c.get('/api/auth/me');
      assert.equal(me2.status, 200, 'a sessão deveria sobreviver ao reinício');
      assert.equal(me2.data.user.username, 'dono');
    } finally {
      await s2.stop();
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
