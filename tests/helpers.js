/* Helpers de teste: sobe o servidor real com banco temporário e um
   cliente HTTP com jar de cookies e suporte a CSRF. */
'use strict';

const { spawn } = require('node:child_process');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');

const ROOT = path.join(__dirname, '..');

async function startServer(extraEnv = {}) {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'sg-test-'));
  const dbPath = path.join(dir, 'test.db');
  const port = 31100 + Math.floor(Math.random() * 800);
  const child = spawn(process.execPath, ['server.js'], {
    cwd: ROOT,
    env: {
      ...process.env,
      PORT: String(port),
      DB_PATH: dbPath,
      SESSION_SECRET: 'segredo-de-teste-fase1',
      LOCKOUT_BASE_SECONDS: '2',
      LOGIN_RATE_BLOCK_SECONDS: '2',
      ...extraEnv,
    },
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
    dir,
    stop: async () => {
      child.kill();
      await new Promise((r) => setTimeout(r, 200));
      fs.rmSync(dir, { recursive: true, force: true });
    },
  };
}

/** Cliente HTTP que guarda cookies e envia o token CSRF quando preciso. */
class Client {
  constructor(base) {
    this.base = base;
    this.cookies = {};
    this.csrf = null;
  }
  cookieHeader() {
    return Object.entries(this.cookies).map(([k, v]) => `${k}=${v}`).join('; ');
  }
  storeCookies(res) {
    const list = typeof res.headers.getSetCookie === 'function' ? res.headers.getSetCookie() : [];
    for (const sc of list) {
      const pair = sc.split(';')[0];
      const eq = pair.indexOf('=');
      if (eq > 0) this.cookies[pair.slice(0, eq)] = pair.slice(eq + 1);
    }
  }
  async fetchCsrf() {
    const res = await fetch(this.base + '/api/csrf-token', { headers: { Cookie: this.cookieHeader() } });
    this.storeCookies(res);
    const data = await res.json().catch(() => ({}));
    this.csrf = data.csrfToken || null;
    return this.csrf;
  }
  async req(method, p, body, opts = {}) {
    const headers = { 'Content-Type': 'application/json' };
    const cookie = this.cookieHeader();
    if (cookie) headers.Cookie = cookie;
    if (method !== 'GET') {
      if (!this.csrf) await this.fetchCsrf();
      if (this.csrf) headers['X-CSRF-Token'] = this.csrf;
    }
    const res = await fetch(this.base + p, {
      method,
      headers,
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
    this.storeCookies(res);
    let data = {};
    try { data = await res.json(); } catch { /* sem corpo */ }
    if (res.status === 403 && /CSRF/i.test(data.error || '') && !opts._retried) {
      this.csrf = null;
      return this.req(method, p, body, { ...opts, _retried: true });
    }
    return { status: res.status, data };
  }
  get(p) { return this.req('GET', p); }
  post(p, body) { return this.req('POST', p, body); }
  put(p, body) { return this.req('PUT', p, body); }
  del(p, body) { return this.req('DELETE', p, body); }
}

module.exports = { startServer, Client };
