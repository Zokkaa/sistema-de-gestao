/**
 * Sistema de Gestão — backend (Node.js + Express + SQLite)
 * Para empresas de telecomunicações e outros ramos de serviços.
 *
 * Funcionalidades: configuração inicial do dono, login com perfis
 * (Administrador, TI, Atendente, Técnico), 2FA via TOTP obrigatório
 * para Administrador/TI, bloqueio permanente após 5 senhas erradas
 * (só o dono desbloqueia), gestão de usuários restrita, lista de IPs
 * permitidos (registro + auditoria; o bloqueio por IP é aplicado no
 * firewall/servidor ao hospedar), clientes, chamados, financeiro com
 * mensalidades automáticas de 12 meses, ordens de serviço de campo e
 * registro de auditoria.
 *
 * Segurança (Fase 1, 2026-12-10):
 * - 2FA TOTP é OBRIGATÓRIO para Administrador/TI, verificado no servidor:
 *   sem 2FA ativo não há sessão completa nem ação sensível.
 * - Sessões persistentes em SQLite (nada de MemoryStore), cookie
 *   HttpOnly + SameSite=Lax + Secure automático (HTTPS), e regeneração
 *   do id de sessão após login e após confirmar o 2FA.
 * - Rate limiting por IP no login/2FA com bloqueio progressivo; a conta
 *   do dono também tem bloqueio temporário escalonado (nunca permanente).
 * - Dinheiro em CENTAVOS INTEIROS no banco (a API continua em reais);
 *   validação server-side de valores, datas e relacionamentos, e
 *   transações SQL atômicas nas operações financeiras em lote.
 * - Permissões por campo (whitelist por rota/perfil) e proteção CSRF
 *   (double-submit cookie + validação de Origin/Referer) em toda
 *   mutação da API.
 *
 * Uso: npm install && npm start  →  http://localhost:3000
 * Testes: npm test
 * Variáveis de ambiente opcionais: PORT, SESSION_SECRET, DB_PATH,
 * LOCKOUT_BASE_SECONDS (base do bloqueio temporário do dono),
 * LOGIN_RATE_BLOCK_SECONDS (base do bloqueio por IP).
 */
'use strict';

const path = require('path');
const crypto = require('crypto');
const express = require('express');
const session = require('express-session');
const bcrypt = require('bcryptjs');
const { DatabaseSync } = require('node:sqlite');
const { authenticator } = require('otplib');

const PORT = process.env.PORT || 3000;
const DB_PATH = process.env.DB_PATH || path.join(__dirname, 'sistema.db');
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const MAX_FAILED_ATTEMPTS = 5;
const LOCKOUT_BASE_SECONDS = Math.max(1, Number(process.env.LOCKOUT_BASE_SECONDS) || 60);
const LOGIN_RATE_BLOCK_SECONDS = Math.max(1, Number(process.env.LOGIN_RATE_BLOCK_SECONDS) || 60);
const LOCKOUT_DURATIONS = [1, 5, 15, 60].map((m) => m * LOCKOUT_BASE_SECONDS); // 1m, 5m, 15m, 60m

if (!process.env.SESSION_SECRET) {
  console.warn('[AVISO] SESSION_SECRET não definido — usando segredo temporário (sessões expiram ao reiniciar). Defina SESSION_SECRET no .env em produção.');
}

const app = express();
// Proxy confiável: por padrão NÃO confia em proxy nenhum, então o IP
// registrado (auditoria, rate limiting) é sempre o endereço do socket —
// um cliente não pode forjá-lo com X-Forwarded-For. Atrás de um proxy
// reverso que você controla (ex.: Nginx), defina TRUST_PROXY com o nº de
// saltos ('1'), o IP do proxy ou 'loopback' (proxy local). Nunca use '*'
// ou 'true' em produção: qualquer um poderia forjar o IP de origem.
function parseTrustProxy(v) {
  if (v === undefined || v === '') return false;
  const s = String(v).trim().toLowerCase();
  if (s === 'false' || s === '0' || s === 'no') return false;
  if (s === 'true') return true;
  if (/^\d+$/.test(s)) return Number(s);
  return v; // 'loopback', IP, CIDR ou lista separada por vírgula
}
const TRUST_PROXY = parseTrustProxy(process.env.TRUST_PROXY);
app.set('trust proxy', TRUST_PROXY); // necessário para req.ip / req.secure atrás de proxy
app.disable('x-powered-by');
app.use((req, res, next) => {
  // Defesa em profundidade contra XSS/clickjacking (o escape de conteúdo
  // continua sendo feito no frontend com esc()).
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  next();
});
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: false }));

// ---------------------------------------------------------------------------
// Banco de dados
// ---------------------------------------------------------------------------
const db = new DatabaseSync(DB_PATH);
db.exec('PRAGMA journal_mode = WAL; PRAGMA foreign_keys = ON;');

db.exec(`
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('Administrador','TI','Atendente','Técnico')),
  is_owner INTEGER NOT NULL DEFAULT 0,
  totp_secret TEXT,
  totp_enabled INTEGER NOT NULL DEFAULT 0,
  locked INTEGER NOT NULL DEFAULT 0,
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until TEXT,
  lockout_level INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
  created_by TEXT
);

CREATE TABLE IF NOT EXISTS clients (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  document TEXT,
  phone TEXT,
  email TEXT,
  address TEXT,
  plan TEXT,
  monthly_value REAL NOT NULL DEFAULT 0,
  monthly_value_cents INTEGER NOT NULL DEFAULT 0,
  status TEXT NOT NULL DEFAULT 'Ativo' CHECK (status IN ('Ativo','Inativo','Suspenso')),
  created_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);

CREATE TABLE IF NOT EXISTS tickets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  client_id INTEGER REFERENCES clients(id) ON DELETE SET NULL,
  title TEXT NOT NULL,
  description TEXT,
  priority TEXT NOT NULL DEFAULT 'Média' CHECK (priority IN ('Baixa','Média','Alta','Urgente')),
  assignee TEXT,
  status TEXT NOT NULL DEFAULT 'Aberto' CHECK (status IN ('Aberto','Em atendimento','Resolvido','Fechado')),
  created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
  updated_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);

CREATE TABLE IF NOT EXISTS transactions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  type TEXT NOT NULL CHECK (type IN ('receita','despesa')),
  description TEXT NOT NULL,
  category TEXT,
  amount REAL NOT NULL,
  amount_cents INTEGER NOT NULL DEFAULT 0,
  due_date TEXT,
  status TEXT NOT NULL DEFAULT 'pendente' CHECK (status IN ('pendente','pago')),
  client_id INTEGER REFERENCES clients(id) ON DELETE SET NULL,
  installment_number INTEGER,
  installment_total INTEGER,
  created_at TEXT NOT NULL DEFAULT (datetime('now','localtime')),
  paid_at TEXT
);

CREATE TABLE IF NOT EXISTS field_orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  client_id INTEGER REFERENCES clients(id) ON DELETE SET NULL,
  title TEXT NOT NULL,
  technician TEXT NOT NULL,
  address TEXT,
  scheduled_date TEXT,
  scheduled_time TEXT,
  status TEXT NOT NULL DEFAULT 'Agendada' CHECK (status IN ('Agendada','Deslocamento','Execução','Concluída','Cancelada')),
  notes TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);

CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER,
  username TEXT,
  action TEXT NOT NULL,
  details TEXT,
  ip TEXT,
  created_at TEXT NOT NULL DEFAULT (datetime('now','localtime'))
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  sid TEXT PRIMARY KEY,
  sess TEXT NOT NULL,
  expires INTEGER NOT NULL
);
`);

// Migração de bancos antigos: novas colunas + dinheiro em centavos.
function tableColumns(table) {
  return db.prepare(`PRAGMA table_info(${table})`).all().map((c) => c.name);
}
function ensureColumn(table, column, ddl) {
  if (!tableColumns(table).includes(column)) {
    db.exec(`ALTER TABLE ${table} ADD COLUMN ${column} ${ddl}`);
  }
}
ensureColumn('users', 'locked_until', 'TEXT');
ensureColumn('users', 'lockout_level', 'INTEGER NOT NULL DEFAULT 0');
ensureColumn('clients', 'monthly_value_cents', 'INTEGER NOT NULL DEFAULT 0');
ensureColumn('transactions', 'amount_cents', 'INTEGER NOT NULL DEFAULT 0');
if (!db.prepare('SELECT value FROM settings WHERE key = ?').get('money_migrated_v2')) {
  // Converte valores REAL existentes para centavos inteiros, uma única vez.
  db.exec('BEGIN');
  try {
    db.prepare('UPDATE transactions SET amount_cents = CAST(ROUND(amount * 100) AS INTEGER)').run();
    db.prepare('UPDATE clients SET monthly_value_cents = CAST(ROUND(monthly_value * 100) AS INTEGER)').run();
    db.prepare("INSERT INTO settings (key, value) VALUES ('money_migrated_v2', '1')").run();
    db.exec('COMMIT');
  } catch (e) {
    db.exec('ROLLBACK');
    throw e;
  }
}

// Lista de IPs permitidos (registro gerenciado pelo dono; o bloqueio por IP
// deve ser aplicado no firewall/servidor ao hospedar — ver README).
if (!db.prepare('SELECT value FROM settings WHERE key = ?').get('allowed_ips')) {
  db.prepare('INSERT INTO settings (key, value) VALUES (?, ?)').run('allowed_ips', '[]');
}

// ---------------------------------------------------------------------------
// Sessões persistentes em SQLite (substitui o MemoryStore padrão)
// ---------------------------------------------------------------------------
class SQLiteSessionStore extends session.Store {
  get(sid, cb) {
    try {
      const row = db.prepare('SELECT sess, expires FROM sessions WHERE sid = ?').get(sid);
      if (!row || row.expires <= Date.now()) {
        if (row) db.prepare('DELETE FROM sessions WHERE sid = ?').run(sid);
        return cb(null, null);
      }
      return cb(null, JSON.parse(row.sess));
    } catch (e) { return cb(e); }
  }
  set(sid, sess, cb) {
    try {
      const expires = Date.now() + (sess.cookie?.maxAge || 8 * 60 * 60 * 1000);
      db.prepare('INSERT INTO sessions (sid, sess, expires) VALUES (?, ?, ?) ON CONFLICT(sid) DO UPDATE SET sess = excluded.sess, expires = excluded.expires')
        .run(sid, JSON.stringify(sess), expires);
      if (Math.random() < 0.05) db.prepare('DELETE FROM sessions WHERE expires <= ?').run(Date.now());
      return cb && cb(null);
    } catch (e) { return cb && cb(e); }
  }
  destroy(sid, cb) {
    try { db.prepare('DELETE FROM sessions WHERE sid = ?').run(sid); return cb && cb(null); }
    catch (e) { return cb && cb(e); }
  }
  touch(sid, sess, cb) {
    try {
      const expires = Date.now() + (sess.cookie?.maxAge || 8 * 60 * 60 * 1000);
      db.prepare('UPDATE sessions SET expires = ? WHERE sid = ?').run(expires, sid);
      return cb && cb(null);
    } catch (e) { return cb && cb(e); }
  }
  all(cb) {
    try {
      const rows = db.prepare('SELECT sess FROM sessions WHERE expires > ?').all(Date.now());
      return cb(null, rows.map((r) => JSON.parse(r.sess)));
    } catch (e) { return cb(e); }
  }
  clear(cb) {
    try { db.prepare('DELETE FROM sessions').run(); return cb && cb(null); }
    catch (e) { return cb && cb(e); }
  }
  length(cb) {
    try { return cb(null, db.prepare('SELECT COUNT(*) AS n FROM sessions WHERE expires > ?').get(Date.now()).n); }
    catch (e) { return cb(e); }
  }
}

app.use(session({
  store: new SQLiteSessionStore(),
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: 'auto', maxAge: 8 * 60 * 60 * 1000 },
}));
app.use(express.static(path.join(__dirname, 'public')));

// ---------------------------------------------------------------------------
// Utilidades
// ---------------------------------------------------------------------------
function getUserById(id) {
  return db.prepare('SELECT id, username, role, is_owner, totp_enabled, locked, failed_attempts, locked_until, lockout_level, created_at, created_by FROM users WHERE id = ?').get(id);
}
function getUserAuthByUsername(username) {
  return db.prepare('SELECT * FROM users WHERE username = ?').get(username);
}
function publicUser(u) {
  if (!u) return null;
  const { password_hash, totp_secret, ...rest } = u;
  return rest;
}
function audit(req, action, details) {
  // NUNCA leia X-Forwarded-For diretamente: qualquer cliente pode forjá-lo.
  // req.ip já é calculado pelo Express a partir da cadeia de proxies
  // confiáveis (ver TRUST_PROXY); sem proxy confiável, é o endereço do
  // socket — o único valor em que se pode confiar.
  const ip = req.ip || req.socket?.remoteAddress || '';
  db.prepare('INSERT INTO audit_log (user_id, username, action, details, ip) VALUES (?, ?, ?, ?, ?)')
    .run(req.session?.userId || null, req.session?.username || 'sistema', action, details || '', ip);
}
function addMonths(dateStr, months) {
  const d = new Date(dateStr + 'T12:00:00');
  const day = d.getDate();
  d.setMonth(d.getMonth() + months);
  if (d.getDate() < day) d.setDate(0); // ajusta fim de mês
  return d.toISOString().slice(0, 10);
}
function todayStr() { return new Date().toISOString().slice(0, 10); }

/** Valida data no formato AAAA-MM-DD e com dia real no calendário. */
function isValidDate(s) {
  if (typeof s !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(s)) return false;
  const d = new Date(s + 'T12:00:00');
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 10) === s;
}

/**
 * Valida um valor monetário (número ou string numérica) e devolve
 * centavos inteiros. Rejeita negativo (quando `minCents` é 0), zero
 * (quando `allowZero` é falso), não-finito e mais de 2 casas decimais.
 */
function parseMoney(value, { allowZero = true, maxReais = 999999999.99 } = {}) {
  if (value === null || value === undefined || value === '') {
    throw new Error('Informe um valor monetário.');
  }
  const str = String(value).trim().replace(',', '.');
  if (!/^\d+(\.\d{1,2})?$/.test(str)) {
    throw new Error('Valor inválido: use no máximo 2 casas decimais e sem sinal negativo.');
  }
  const reais = Number(str);
  if (!Number.isFinite(reais) || reais > maxReais) throw new Error('Valor fora do limite permitido.');
  const cents = Math.round(reais * 100);
  if (!allowZero && cents <= 0) throw new Error('O valor precisa ser maior que zero.');
  if (cents < 0) throw new Error('Valores negativos não são permitidos.');
  return cents;
}
const toReais = (cents) => (Number(cents) || 0) / 100;
const brl = (cents) => `R$ ${(toReais(cents)).toFixed(2)}`;

function transactionRow(row) {
  if (!row) return null;
  const { amount_cents, ...rest } = row;
  return { ...rest, amount: toReais(amount_cents) };
}
function clientRow(row) {
  if (!row) return null;
  const { monthly_value_cents, monthly_value, ...rest } = row;
  return { ...rest, monthly_value: toReais(monthly_value_cents) };
}

/** Gera as 12 mensalidades de um cliente com plano (operação atômica). */
function generateInstallments(clientId, plan, monthlyCents, startDate) {
  const insert = db.prepare(
    'INSERT INTO transactions (type, description, category, amount, amount_cents, due_date, status, client_id, installment_number, installment_total) VALUES (?,?,?,?,?,?,?,?,?,?)');
  db.exec('BEGIN');
  try {
    for (let i = 0; i < 12; i++) {
      insert.run('receita', `Mensalidade ${plan} (${i + 1}/12)`, 'Mensalidade',
        toReais(monthlyCents), monthlyCents, addMonths(startDate, i), 'pendente', clientId, i + 1, 12);
    }
    db.exec('COMMIT');
  } catch (e) {
    db.exec('ROLLBACK');
    throw e;
  }
}

/** Ao trocar o plano, atualiza só as mensalidades futuras não pagas. */
function updateUnpaidInstallments(clientId, plan, monthlyCents) {
  const rows = db.prepare(
    `SELECT id, installment_number, due_date FROM transactions
     WHERE client_id = ? AND category = 'Mensalidade' AND status = 'pendente' AND due_date >= ?`).all(clientId, todayStr());
  const upd = db.prepare('UPDATE transactions SET amount = ?, amount_cents = ?, description = ? WHERE id = ?');
  db.exec('BEGIN');
  try {
    rows.forEach((r) => {
      upd.run(toReais(monthlyCents), monthlyCents, `Mensalidade ${plan} (parcela ${r.installment_number}/12)`, r.id);
    });
    db.exec('COMMIT');
  } catch (e) {
    db.exec('ROLLBACK');
    throw e;
  }
  return rows.length;
}

function withTransaction(fn) {
  db.exec('BEGIN');
  try { const r = fn(); db.exec('COMMIT'); return r; }
  catch (e) { db.exec('ROLLBACK'); throw e; }
}

// ---------------------------------------------------------------------------
// Proteção CSRF (double-submit cookie + validação de Origin/Referer)
// Toda mutação da API exige o header X-CSRF-Token igual ao cookie.
// O token é obtido em GET /api/csrf-token (público) e rotacionado no login.
// ---------------------------------------------------------------------------
const CSRF_COOKIE = 'csrf_token';
function newCsrfToken() { return crypto.randomBytes(32).toString('hex'); }
function setCsrfCookie(req, res) {
  const token = newCsrfToken();
  res.cookie(CSRF_COOKIE, token, { httpOnly: true, sameSite: 'lax', secure: req.secure ? true : false, path: '/' });
  return token;
}
function safeEqual(a, b) {
  const ba = Buffer.from(String(a || ''));
  const bb = Buffer.from(String(b || ''));
  return ba.length === bb.length && crypto.timingSafeEqual(ba, bb);
}
function csrfProtection(req, res, next) {
  if (req.method === 'GET' || req.method === 'HEAD' || req.method === 'OPTIONS') return next();
  const headerToken = req.headers['x-csrf-token'];
  const cookieToken = req.cookies?.[CSRF_COOKIE] || req.headers.cookie?.split(';').map((c) => c.trim()).find((c) => c.startsWith(CSRF_COOKIE + '='))?.slice(CSRF_COOKIE.length + 1);
  if (!headerToken || !cookieToken || !safeEqual(headerToken, cookieToken)) {
    return res.status(403).json({ error: 'Falha na verificação CSRF. Recarregue a página e tente novamente.' });
  }
  // Validação de origem quando o navegador a envia.
  const origin = req.headers.origin;
  const referer = req.headers.referer;
  const expected = `${req.protocol}://${req.get('host')}`;
  if (origin && origin !== expected) {
    return res.status(403).json({ error: 'Origem da requisição não permitida.' });
  }
  if (!origin && referer) {
    try {
      const refOrigin = new URL(referer).origin;
      if (refOrigin !== expected) return res.status(403).json({ error: 'Origem da requisição não permitida.' });
    } catch { return res.status(403).json({ error: 'Origem da requisição não permitida.' }); }
  }
  next();
}
app.get('/api/csrf-token', (req, res) => {
  const existing = req.headers.cookie?.split(';').map((c) => c.trim()).find((c) => c.startsWith(CSRF_COOKIE + '='))?.slice(CSRF_COOKIE.length + 1);
  if (existing && /^[a-f0-9]{64}$/.test(existing)) return res.json({ csrfToken: existing });
  res.json({ csrfToken: setCsrfCookie(req, res) });
});
app.use('/api', csrfProtection);

// ---------------------------------------------------------------------------
// Rate limiting por IP (login e 2FA) — em memória; para várias instâncias
// use um armazenamento compartilhado (ex.: Redis). Ver README.
// ---------------------------------------------------------------------------
const ipLoginState = new Map(); // ip -> { fails, blockedUntil, blockCount }
function loginRateLimit(req, res, next) {
  const ip = req.ip || req.socket?.remoteAddress || 'desconhecido';
  const now = Date.now();
  const st = ipLoginState.get(ip);
  if (st && st.blockedUntil && st.blockedUntil > now) {
    const secs = Math.ceil((st.blockedUntil - now) / 1000);
    return res.status(429).json({ error: `Muitas tentativas. Tente novamente em ${secs} segundo(s).` });
  }
  req.loginIp = ip;
  req.recordLoginFailure = () => {
    const s = ipLoginState.get(ip) || { fails: 0, blockedUntil: 0, blockCount: 0 };
    s.fails += 1;
    if (s.fails >= 10) {
      s.blockCount += 1;
      const secs = LOGIN_RATE_BLOCK_SECONDS * Math.pow(2, Math.min(s.blockCount - 1, 5));
      s.blockedUntil = Date.now() + secs * 1000;
      s.fails = 0;
    }
    ipLoginState.set(ip, s);
  };
  req.clearLoginFailures = () => ipLoginState.delete(ip);
  next();
}

// ---------------------------------------------------------------------------
// Autenticação e autorização
// ---------------------------------------------------------------------------
const ADMIN_TI = ['Administrador', 'TI'];
function requiresTotp(role) { return ADMIN_TI.includes(role); }

function requireAuth(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: 'Não autenticado. Faça login.' });
  const user = getUserById(req.session.userId);
  if (!user) { req.session.destroy(() => {}); return res.status(401).json({ error: 'Sessão inválida.' }); }
  if (user.locked) return res.status(403).json({ error: 'Conta bloqueada. Peça ao dono do sistema para desbloquear.' });
  if (user.locked_until && new Date(user.locked_until).getTime() > Date.now()) {
    return res.status(403).json({ error: 'Conta temporariamente bloqueada após várias senhas erradas. Tente novamente mais tarde.' });
  }
  // 2FA obrigatório para Administrador/TI — verificado no servidor.
  if (requiresTotp(user.role) && !user.totp_enabled) {
    return res.status(403).json({ error: 'Verificação em duas etapas (2FA) obrigatória para este perfil. Conclua a ativação do 2FA.' });
  }
  req.user = user;
  next();
}
/**
 * Rotas de ativação do 2FA: aceitam sessão completa OU sessão limitada
 * (pendingTotpSetup), criada no setup/login quando o 2FA ainda não existe.
 */
function requireAuthOrTotpSetup(req, res, next) {
  if (req.session.userId) return requireAuth(req, res, next);
  const pendingId = req.session.pendingTotpSetup;
  if (!pendingId) return res.status(401).json({ error: 'Não autenticado. Faça login.' });
  const user = getUserById(pendingId);
  if (!user) { req.session.destroy(() => {}); return res.status(401).json({ error: 'Sessão inválida.' }); }
  req.user = user;
  req.totpSetupOnly = true;
  next();
}
function requireRoles(...roles) {
  return (req, res, next) => {
    if (!roles.includes(req.user.role)) return res.status(403).json({ error: 'Sem permissão para esta ação.' });
    next();
  };
}
function requireOwner(req, res, next) {
  if (!req.user.is_owner) return res.status(403).json({ error: 'Somente o dono do sistema (Administrador principal) pode fazer isso.' });
  next();
}
/**
 * Ações sensíveis exigem 2FA ATIVO + código válido do próprio usuário.
 * Sem 2FA ativo, a ação é recusada — não há exceção.
 */
function requireTotpForSensitive(req, res, next) {
  const full = db.prepare('SELECT totp_secret, totp_enabled FROM users WHERE id = ?').get(req.user.id);
  if (!full || !full.totp_enabled || !full.totp_secret) {
    return res.status(403).json({ error: 'Esta ação exige a verificação em duas etapas (2FA) ativa. Ative o 2FA em Segurança.' });
  }
  const code = String(req.body?.totpCode || '').trim();
  if (!code || !authenticator.check(code, full.totp_secret)) {
    return res.status(403).json({ error: 'Confirme com o código do aplicativo autenticador (2FA).' });
  }
  next();
}

// ---------------------------------------------------------------------------
// Status / configuração inicial / login
// ---------------------------------------------------------------------------
app.get('/api/status', (req, res) => {
  const count = db.prepare('SELECT COUNT(*) AS n FROM users').get().n;
  res.json({
    needsSetup: count === 0,
    loggedIn: !!req.session.userId,
    user: req.session.userId ? publicUser(getUserById(req.session.userId)) : null,
    pendingTotpSetup: !!req.session.pendingTotpSetup,
  });
});

/** Primeira abertura: cria a conta do dono (Administrador principal). */
app.post('/api/setup', (req, res) => {
  const count = db.prepare('SELECT COUNT(*) AS n FROM users').get().n;
  if (count > 0) return res.status(403).json({ error: 'O sistema já foi configurado.' });
  const { username, password } = req.body || {};
  if (!username || !password || String(password).length < 6) {
    return res.status(400).json({ error: 'Informe usuário e uma senha com no mínimo 6 caracteres.' });
  }
  if (!/^[A-Za-z0-9_.\-]{3,50}$/.test(String(username).trim())) {
    return res.status(400).json({ error: 'Usuário inválido: 3 a 50 caracteres (letras, números, _ . -).' });
  }
  const hash = bcrypt.hashSync(String(password), 10);
  const info = db.prepare(
    'INSERT INTO users (username, password_hash, role, is_owner, created_by) VALUES (?, ?, ?, 1, ?)').run(String(username).trim(), hash, 'Administrador', 'configuração inicial');
  const user = getUserById(info.lastInsertRowid);
  // NÃO cria sessão completa: o dono só entra depois de ativar o 2FA.
  req.session.pendingTotpSetup = user.id;
  audit(req, 'setup', `Conta do dono criada (${user.username}) — aguardando ativação do 2FA`);
  res.json({ ok: true, user: publicUser(user), requireTotpSetup: true, message: 'Conta do dono criada. Agora ative a verificação em duas etapas para liberar o acesso.' });
});

app.post('/api/auth/login', loginRateLimit, (req, res) => {
  const { username, password } = req.body || {};
  const user = getUserAuthByUsername(String(username || '').trim());
  if (!user) {
    req.recordLoginFailure();
    audit(req, 'login_falhou', `Usuário inexistente: ${String(username || '').trim()}`);
    return res.status(401).json({ error: 'Usuário ou senha inválidos.' });
  }
  if (user.locked) {
    audit(req, 'login_bloqueado', `Tentativa de login em conta bloqueada: ${user.username}`);
    return res.status(403).json({ error: 'Conta bloqueada. Peça ao dono do sistema para desbloquear.' });
  }
  if (user.locked_until && new Date(user.locked_until).getTime() > Date.now()) {
    const secs = Math.ceil((new Date(user.locked_until).getTime() - Date.now()) / 1000);
    audit(req, 'login_bloqueado_temporario', `Tentativa de login em conta temporariamente bloqueada: ${user.username}`);
    return res.status(403).json({ error: `Conta temporariamente bloqueada após várias senhas erradas. Tente novamente em ${secs} segundo(s).` });
  }
  if (!bcrypt.compareSync(String(password || ''), user.password_hash)) {
    req.recordLoginFailure();
    const attempts = user.failed_attempts + 1;
    if (user.is_owner) {
      // Dono: bloqueio TEMPORÁRIO escalonado (nunca permanente).
      if (attempts >= MAX_FAILED_ATTEMPTS) {
        const level = Math.min(user.lockout_level || 0, LOCKOUT_DURATIONS.length - 1);
        const secs = LOCKOUT_DURATIONS[level];
        const until = new Date(Date.now() + secs * 1000).toISOString();
        db.prepare('UPDATE users SET failed_attempts = 0, lockout_level = ?, locked_until = ? WHERE id = ?')
          .run((user.lockout_level || 0) + 1, until, user.id);
        audit(req, 'conta_bloqueada_temporaria', `Conta do dono bloqueada temporariamente por ${secs}s após ${attempts} senhas erradas`);
        return res.status(403).json({ error: `Conta temporariamente bloqueada após ${attempts} senhas erradas. Tente novamente em ${secs} segundos.` });
      }
      db.prepare('UPDATE users SET failed_attempts = ? WHERE id = ?').run(attempts, user.id);
      audit(req, 'login_falhou', `Senha errada para o dono (${attempts}/${MAX_FAILED_ATTEMPTS})`);
      return res.status(401).json({ error: `Usuário ou senha inválidos. Tentativa ${attempts} de ${MAX_FAILED_ATTEMPTS}.` });
    }
    if (attempts >= MAX_FAILED_ATTEMPTS) {
      db.prepare('UPDATE users SET failed_attempts = ?, locked = 1 WHERE id = ?').run(attempts, user.id);
      audit(req, 'conta_bloqueada', `Conta ${user.username} bloqueada após ${attempts} senhas erradas`);
      return res.status(403).json({ error: 'Conta bloqueada após 5 senhas erradas. Somente o dono pode desbloquear.' });
    }
    db.prepare('UPDATE users SET failed_attempts = ? WHERE id = ?').run(attempts, user.id);
    audit(req, 'login_falhou', `Senha errada para ${user.username} (${attempts}/${MAX_FAILED_ATTEMPTS})`);
    return res.status(401).json({ error: `Usuário ou senha inválidos. Tentativa ${attempts} de ${MAX_FAILED_ATTEMPTS}.` });
  }
  db.prepare('UPDATE users SET failed_attempts = 0, lockout_level = 0, locked_until = NULL WHERE id = ?').run(user.id);
  req.clearLoginFailures();
  // Administrador/TI sem 2FA: sessão LIMITADA só para concluir o setup.
  if (requiresTotp(user.role) && !user.totp_enabled) {
    delete req.session.userId;
    delete req.session.username;
    req.session.pendingTotpSetup = user.id;
    return res.json({ ok: true, requireTotpSetup: true, message: 'Ative a verificação em duas etapas para liberar o acesso.' });
  }
  // 2FA obrigatório para Administrador/TI com TOTP ativado
  if (user.totp_enabled && user.totp_secret) {
    delete req.session.userId;
    delete req.session.username;
    req.session.pending2fa = user.id;
    return res.json({ ok: true, require2fa: true, message: 'Digite o código do aplicativo autenticador.' });
  }
  req.session.regenerate((err) => {
    if (err) return res.status(500).json({ error: 'Erro ao criar a sessão.' });
    req.session.userId = user.id;
    req.session.username = user.username;
    setCsrfCookie(req, res); // rotaciona o token CSRF no login
    audit(req, 'login', `Login de ${user.username} (${user.role})`);
    res.json({ ok: true, user: publicUser(getUserById(user.id)) });
  });
});

app.post('/api/auth/2fa', loginRateLimit, (req, res) => {
  const pendingId = req.session.pending2fa;
  if (!pendingId) return res.status(400).json({ error: 'Nenhuma verificação de dois fatores pendente.' });
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(pendingId);
  if (!user || !user.totp_secret) return res.status(400).json({ error: 'Verificação indisponível.' });
  const code = String(req.body?.code || '').trim();
  if (!authenticator.check(code, user.totp_secret)) {
    req.recordLoginFailure();
    audit(req, '2fa_falhou', `Código 2FA inválido para ${user.username}`);
    return res.status(401).json({ error: 'Código inválido. Tente novamente.' });
  }
  req.clearLoginFailures();
  delete req.session.pending2fa;
  req.session.regenerate((err) => {
    if (err) return res.status(500).json({ error: 'Erro ao criar a sessão.' });
    req.session.userId = user.id;
    req.session.username = user.username;
    setCsrfCookie(req, res);
    audit(req, 'login_2fa', `Login com 2FA de ${user.username} (${user.role})`);
    res.json({ ok: true, user: publicUser(getUserById(user.id)) });
  });
});

/** Gera o segredo TOTP (o dono/usuário escaneia o QR no app autenticador). */
app.post('/api/auth/totp/setup', requireAuthOrTotpSetup, (req, res) => {
  const full = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
  if (full.totp_enabled) return res.json({ ok: true, alreadyEnabled: true });
  const secret = authenticator.generateSecret();
  db.prepare('UPDATE users SET totp_secret = ? WHERE id = ?').run(secret, req.user.id);
  const otpauthUrl = authenticator.keyuri(req.user.username, 'Sistema de Gestão', secret);
  res.json({ ok: true, secret, otpauthUrl });
});

app.post('/api/auth/totp/confirm', requireAuthOrTotpSetup, (req, res) => {
  const full = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
  const code = String(req.body?.code || '').trim();
  if (!full.totp_secret || !authenticator.check(code, full.totp_secret)) {
    return res.status(401).json({ error: 'Código inválido. Confira o aplicativo autenticador.' });
  }
  db.prepare('UPDATE users SET totp_enabled = 1 WHERE id = ?').run(req.user.id);
  const wasSetupOnly = !!req.totpSetupOnly;
  audit(req, '2fa_ativado', `2FA ativado por ${req.user.username}`);
  if (wasSetupOnly) {
    // Concluiu o setup obrigatório: promove a sessão limitada a completa.
    delete req.session.pendingTotpSetup;
    req.session.regenerate((err) => {
      if (err) return res.status(500).json({ error: 'Erro ao criar a sessão.' });
      req.session.userId = full.id;
      req.session.username = full.username;
      setCsrfCookie(req, res);
      return res.json({ ok: true, user: publicUser(getUserById(full.id)) });
    });
    return;
  }
  res.json({ ok: true });
});

app.post('/api/auth/logout', (req, res) => {
  audit(req, 'logout', `Logout de ${req.session.username || ''}`);
  res.clearCookie(CSRF_COOKIE, { path: '/' });
  req.session.destroy(() => res.json({ ok: true }));
});

app.get('/api/auth/me', requireAuth, (req, res) => res.json({ user: publicUser(req.user) }));

// ---------------------------------------------------------------------------
// Usuários (somente Administrador/TI) — criar/editar/excluir exige 2FA
// ---------------------------------------------------------------------------
app.get('/api/users', requireAuth, requireRoles('Administrador', 'TI'), (req, res) => {
  const rows = db.prepare('SELECT id, username, role, is_owner, totp_enabled, locked, failed_attempts, created_at, created_by FROM users ORDER BY username').all();
  res.json(rows);
});

app.post('/api/users', requireAuth, requireRoles('Administrador', 'TI'), requireTotpForSensitive, (req, res) => {
  const { username, password, role } = req.body || {};
  if (!username || !password || String(password).length < 6) return res.status(400).json({ error: 'Informe usuário e senha com no mínimo 6 caracteres.' });
  if (!/^[A-Za-z0-9_.\-]{3,50}$/.test(String(username).trim())) {
    return res.status(400).json({ error: 'Usuário inválido: 3 a 50 caracteres (letras, números, _ . -).' });
  }
  if (!['Administrador', 'TI', 'Atendente', 'Técnico'].includes(role)) return res.status(400).json({ error: 'Perfil inválido.' });
  try {
    const hash = bcrypt.hashSync(String(password), 10);
    const info = db.prepare('INSERT INTO users (username, password_hash, role, created_by) VALUES (?, ?, ?, ?)')
      .run(String(username).trim(), hash, role, req.user.username);
    audit(req, 'usuario_criado', `Usuário ${username} criado com perfil ${role}`);
    res.status(201).json(publicUser(getUserById(info.lastInsertRowid)));
  } catch (e) {
    res.status(400).json({ error: 'Nome de usuário já existe.' });
  }
});

app.put('/api/users/:id', requireAuth, requireRoles('Administrador', 'TI'), requireTotpForSensitive, (req, res) => {
  const target = getUserById(req.params.id);
  if (!target) return res.status(404).json({ error: 'Usuário não encontrado.' });
  // Whitelist: só perfil e senha podem ser alterados (usuário é imutável).
  const { role, password } = req.body || {};
  if (role) {
    if (!['Administrador', 'TI', 'Atendente', 'Técnico'].includes(role)) return res.status(400).json({ error: 'Perfil inválido.' });
    if (target.is_owner) return res.status(403).json({ error: 'O perfil do dono não pode ser alterado.' });
    db.prepare('UPDATE users SET role = ? WHERE id = ?').run(role, target.id);
    audit(req, 'perfil_alterado', `Perfil de ${target.username} alterado para ${role}`);
  }
  if (password) {
    if (String(password).length < 6) return res.status(400).json({ error: 'A senha deve ter no mínimo 6 caracteres.' });
    db.prepare('UPDATE users SET password_hash = ? WHERE id = ?').run(bcrypt.hashSync(String(password), 10), target.id);
    audit(req, 'senha_alterada', `Senha de ${target.username} alterada por ${req.user.username}`);
  }
  res.json(publicUser(getUserById(target.id)));
});

app.delete('/api/users/:id', requireAuth, requireRoles('Administrador', 'TI'), requireTotpForSensitive, (req, res) => {
  const target = getUserById(req.params.id);
  if (!target) return res.status(404).json({ error: 'Usuário não encontrado.' });
  if (target.is_owner) return res.status(403).json({ error: 'A conta do dono não pode ser excluída.' });
  if (target.id === req.user.id) return res.status(403).json({ error: 'Você não pode excluir a própria conta.' });
  db.prepare('DELETE FROM users WHERE id = ?').run(target.id);
  audit(req, 'usuario_excluido', `Usuário ${target.username} excluído`);
  res.json({ ok: true });
});

/** Desbloqueio: só o dono, confirmando a própria senha + código 2FA (obrigatório). */
app.post('/api/users/:id/unlock', requireAuth, requireOwner, (req, res) => {
  const target = getUserById(req.params.id);
  if (!target) return res.status(404).json({ error: 'Usuário não encontrado.' });
  if (!target.locked) return res.status(400).json({ error: 'A conta não está bloqueada.' });
  const owner = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
  if (!bcrypt.compareSync(String(req.body?.password || ''), owner.password_hash)) {
    return res.status(401).json({ error: 'Senha do dono incorreta.' });
  }
  const code = String(req.body?.totpCode || '').trim();
  if (!owner.totp_secret || !authenticator.check(code, owner.totp_secret)) {
    return res.status(401).json({ error: 'Código 2FA do dono inválido.' });
  }
  db.prepare('UPDATE users SET locked = 0, failed_attempts = 0 WHERE id = ?').run(target.id);
  audit(req, 'conta_desbloqueada', `Conta ${target.username} desbloqueada pelo dono`);
  res.json({ ok: true });
});

// ---------------------------------------------------------------------------
// IPs permitidos (somente o dono cadastra; o bloqueio é aplicado no
// firewall/servidor ao hospedar — ver README)
// ---------------------------------------------------------------------------
app.get('/api/settings/ips', requireAuth, requireOwner, (req, res) => {
  const row = db.prepare('SELECT value FROM settings WHERE key = ?').get('allowed_ips');
  res.json({ allowedIps: JSON.parse(row?.value || '[]') });
});

app.put('/api/settings/ips', requireAuth, requireOwner, requireTotpForSensitive, (req, res) => {
  const list = req.body?.allowedIps;
  if (!Array.isArray(list) || list.some((ip) => typeof ip !== 'string' || !ip.trim())) {
    return res.status(400).json({ error: 'Envie uma lista de IPs válida.' });
  }
  const clean = [...new Set(list.map((ip) => ip.trim()))];
  db.prepare('UPDATE settings SET value = ? WHERE key = ?').run(JSON.stringify(clean), 'allowed_ips');
  audit(req, 'ips_atualizados', `Lista de IPs permitidos atualizada: ${clean.join(', ') || '(vazia)'}`);
  res.json({ ok: true, allowedIps: clean });
});

// ---------------------------------------------------------------------------
// Painel
// ---------------------------------------------------------------------------
app.get('/api/dashboard', requireAuth, (req, res) => {
  const isTech = req.user.role === 'Técnico';
  const clientsActive = db.prepare("SELECT COUNT(*) AS n FROM clients WHERE status = 'Ativo'").get().n;
  const ticketsOpen = db.prepare("SELECT COUNT(*) AS n FROM tickets WHERE status IN ('Aberto','Em atendimento')").get().n;
  const today = todayStr();
  const visitsToday = db.prepare("SELECT COUNT(*) AS n FROM field_orders WHERE scheduled_date = ? AND status NOT IN ('Concluída','Cancelada')").get(today).n;
  const overdue = db.prepare("SELECT COUNT(*) AS n, COALESCE(SUM(amount_cents),0) AS total FROM transactions WHERE type='receita' AND status='pendente' AND due_date < ?").get(today);
  const month = today.slice(0, 7);
  const revenue = db.prepare("SELECT COALESCE(SUM(amount_cents),0) AS total FROM transactions WHERE type='receita' AND status='pago' AND strftime('%Y-%m', paid_at) = ?").get(month).total;
  const toReceive = db.prepare("SELECT COALESCE(SUM(amount_cents),0) AS total FROM transactions WHERE type='receita' AND status='pendente' AND strftime('%Y-%m', due_date) = ?").get(month).total;
  const recentTickets = isTech ? [] : db.prepare(
    `SELECT t.*, c.name AS client_name FROM tickets t LEFT JOIN clients c ON c.id = t.client_id
     ORDER BY t.created_at DESC LIMIT 5`).all();
  const myOrders = isTech
    ? db.prepare("SELECT * FROM field_orders WHERE technician = ? AND status NOT IN ('Concluída','Cancelada') ORDER BY scheduled_date LIMIT 5").all(req.user.username)
    : [];
  res.json({
    clientsActive, ticketsOpen, visitsToday,
    overdueCount: overdue.n, overdueTotal: toReais(overdue.total),
    revenueMonth: toReais(revenue), toReceiveMonth: toReais(toReceive),
    recentTickets, myOrders,
  });
});

// ---------------------------------------------------------------------------
// Clientes
// ---------------------------------------------------------------------------
const canManageClients = requireRoles('Administrador', 'TI', 'Atendente');
const CLIENT_STATUSES = ['Ativo', 'Inativo', 'Suspenso'];
function validateClientInput(body, { isUpdate = false } = {}) {
  const out = {};
  if (body.name !== undefined) {
    if (!String(body.name).trim()) throw new Error('Informe o nome do cliente.');
    out.name = String(body.name).trim();
  } else if (!isUpdate) throw new Error('Informe o nome do cliente.');
  if (body.document !== undefined) out.document = String(body.document || '').slice(0, 30);
  if (body.phone !== undefined) out.phone = String(body.phone || '').slice(0, 30);
  if (body.email !== undefined) {
    if (body.email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(body.email))) throw new Error('E-mail inválido.');
    out.email = String(body.email || '').slice(0, 100);
  }
  if (body.address !== undefined) out.address = String(body.address || '').slice(0, 300);
  if (body.plan !== undefined) out.plan = String(body.plan || '').slice(0, 100);
  if (body.monthly_value !== undefined) out.monthly_value_cents = parseMoney(body.monthly_value, { allowZero: true });
  if (body.status !== undefined) {
    if (!CLIENT_STATUSES.includes(body.status)) throw new Error('Situação inválida.');
    out.status = body.status;
  }
  return out;
}

app.get('/api/clients', requireAuth, requireRoles('Administrador', 'TI', 'Atendente'), (req, res) => {
  const { search = '', status = '' } = req.query;
  let sql = 'SELECT * FROM clients WHERE 1=1';
  const params = [];
  if (search) { sql += ' AND (name LIKE ? OR document LIKE ? OR phone LIKE ?)'; params.push(`%${search}%`, `%${search}%`, `%${search}%`); }
  if (status) {
    if (!CLIENT_STATUSES.includes(status)) return res.status(400).json({ error: 'Situação inválida.' });
    sql += ' AND status = ?'; params.push(status);
  }
  sql += ' ORDER BY name';
  res.json(db.prepare(sql).all(...params).map(clientRow));
});

app.get('/api/clients/:id', requireAuth, requireRoles('Administrador', 'TI', 'Atendente'), (req, res) => {
  const client = db.prepare('SELECT * FROM clients WHERE id = ?').get(req.params.id);
  if (!client) return res.status(404).json({ error: 'Cliente não encontrado.' });
  const installments = db.prepare("SELECT * FROM transactions WHERE client_id = ? AND category = 'Mensalidade' ORDER BY due_date").all(client.id).map(transactionRow);
  res.json({ ...clientRow(client), installments });
});

app.post('/api/clients', requireAuth, canManageClients, (req, res) => {
  let data;
  try { data = validateClientInput(req.body || {}); } catch (e) { return res.status(400).json({ error: e.message }); }
  const valueCents = data.monthly_value_cents ?? 0;
  const plan = data.plan || '';
  const info = withTransaction(() => db.prepare(
    'INSERT INTO clients (name, document, phone, email, address, plan, monthly_value, monthly_value_cents, status) VALUES (?,?,?,?,?,?,?,?,?)')
    .run(data.name, data.document || '', data.phone || '', data.email || '', data.address || '', plan, toReais(valueCents), valueCents, data.status || 'Ativo'));
  const client = clientRow(db.prepare('SELECT * FROM clients WHERE id = ?').get(info.lastInsertRowid));
  if (plan && valueCents > 0) {
    try { generateInstallments(client.id, plan, valueCents, todayStr()); } catch (e) { return res.status(500).json({ error: 'Cliente criado, mas não foi possível gerar as mensalidades.' }); }
    audit(req, 'cliente_criado', `Cliente ${client.name} criado com plano ${plan} (12 mensalidades de ${brl(valueCents)})`);
  } else {
    audit(req, 'cliente_criado', `Cliente ${client.name} criado`);
  }
  res.status(201).json(client);
});

app.put('/api/clients/:id', requireAuth, canManageClients, (req, res) => {
  const client = db.prepare('SELECT * FROM clients WHERE id = ?').get(req.params.id);
  if (!client) return res.status(404).json({ error: 'Cliente não encontrado.' });
  // Atendente não altera plano nem valor mensal (só Administrador/TI).
  if (req.user.role === 'Atendente' && (req.body?.plan !== undefined || req.body?.monthly_value !== undefined)) {
    return res.status(403).json({ error: 'Atendentes não podem alterar plano ou valor mensal. Peça a um administrador.' });
  }
  let data;
  try { data = validateClientInput(req.body || {}, { isUpdate: true }); } catch (e) { return res.status(400).json({ error: e.message }); }
  const newPlan = data.plan !== undefined ? data.plan : client.plan;
  const newValueCents = data.monthly_value_cents !== undefined ? data.monthly_value_cents : client.monthly_value_cents;
  const planChanged = newPlan !== client.plan || newValueCents !== client.monthly_value_cents;
  withTransaction(() => {
    db.prepare('UPDATE clients SET name=?, document=?, phone=?, email=?, address=?, plan=?, monthly_value=?, monthly_value_cents=?, status=? WHERE id=?')
      .run(data.name ?? client.name, data.document ?? client.document, data.phone ?? client.phone, data.email ?? client.email,
        data.address ?? client.address, newPlan, toReais(newValueCents), newValueCents, data.status ?? client.status, client.id);
  });
  if (planChanged && newPlan && newValueCents > 0) {
    const existing = db.prepare("SELECT COUNT(*) AS n FROM transactions WHERE client_id = ? AND category = 'Mensalidade'").get(client.id).n;
    if (existing === 0) {
      generateInstallments(client.id, newPlan, newValueCents, todayStr());
    } else {
      const updated = updateUnpaidInstallments(client.id, newPlan, newValueCents);
      audit(req, 'plano_alterado', `Plano de ${client.name} alterado: ${updated} mensalidades futuras atualizadas para ${brl(newValueCents)} (pagas intactas)`);
    }
  }
  audit(req, 'cliente_atualizado', `Cliente ${client.name} atualizado`);
  res.json(clientRow(db.prepare('SELECT * FROM clients WHERE id = ?').get(client.id)));
});

app.delete('/api/clients/:id', requireAuth, requireRoles('Administrador', 'TI'), (req, res) => {
  const client = db.prepare('SELECT * FROM clients WHERE id = ?').get(req.params.id);
  if (!client) return res.status(404).json({ error: 'Cliente não encontrado.' });
  // Preserva o histórico: não apaga cliente com vínculos.
  const links = [
    db.prepare('SELECT COUNT(*) AS n FROM tickets WHERE client_id = ?').get(client.id).n,
    db.prepare('SELECT COUNT(*) AS n FROM transactions WHERE client_id = ?').get(client.id).n,
    db.prepare('SELECT COUNT(*) AS n FROM field_orders WHERE client_id = ?').get(client.id).n,
  ];
  if (links.some((n) => n > 0)) {
    return res.status(409).json({ error: 'Cliente tem chamados, lançamentos ou ordens vinculados. Use a situação Inativo ou Suspenso em vez de excluir.' });
  }
  db.prepare('DELETE FROM clients WHERE id = ?').run(client.id);
  audit(req, 'cliente_excluido', `Cliente ${client.name} excluído`);
  res.json({ ok: true });
});

// ---------------------------------------------------------------------------
// Chamados
// ---------------------------------------------------------------------------
const canTickets = requireRoles('Administrador', 'TI', 'Atendente');
const TICKET_PRIORITIES = ['Baixa', 'Média', 'Alta', 'Urgente'];
const TICKET_STATUSES = ['Aberto', 'Em atendimento', 'Resolvido', 'Fechado'];
app.get('/api/tickets', requireAuth, canTickets, (req, res) => {
  const { status = '', priority = '' } = req.query;
  if (status && !TICKET_STATUSES.includes(status)) return res.status(400).json({ error: 'Status inválido.' });
  if (priority && !TICKET_PRIORITIES.includes(priority)) return res.status(400).json({ error: 'Prioridade inválida.' });
  let sql = `SELECT t.*, c.name AS client_name FROM tickets t LEFT JOIN clients c ON c.id = t.client_id WHERE 1=1`;
  const params = [];
  if (status) { sql += ' AND t.status = ?'; params.push(status); }
  if (priority) { sql += ' AND t.priority = ?'; params.push(priority); }
  sql += ' ORDER BY t.created_at DESC';
  res.json(db.prepare(sql).all(...params));
});

app.post('/api/tickets', requireAuth, canTickets, (req, res) => {
  const { client_id, title, description, priority, assignee } = req.body || {};
  if (!title || !String(title).trim()) return res.status(400).json({ error: 'Informe o título do chamado.' });
  if (priority !== undefined && !TICKET_PRIORITIES.includes(priority)) return res.status(400).json({ error: 'Prioridade inválida.' });
  const clientId = client_id ? Number(client_id) : null;
  if (clientId && !db.prepare('SELECT id FROM clients WHERE id = ?').get(clientId)) {
    return res.status(400).json({ error: 'Cliente não encontrado.' });
  }
  const info = db.prepare('INSERT INTO tickets (client_id, title, description, priority, assignee) VALUES (?,?,?,?,?)')
    .run(clientId, String(title).trim().slice(0, 200), String(description || '').slice(0, 2000), priority || 'Média', String(assignee || '').slice(0, 100));
  audit(req, 'chamado_criado', `Chamado "${title}" aberto`);
  res.status(201).json(db.prepare('SELECT * FROM tickets WHERE id = ?').get(info.lastInsertRowid));
});

app.put('/api/tickets/:id', requireAuth, canTickets, (req, res) => {
  const ticket = db.prepare('SELECT * FROM tickets WHERE id = ?').get(req.params.id);
  if (!ticket) return res.status(404).json({ error: 'Chamado não encontrado.' });
  const { title, description, priority, assignee, status } = req.body || {};
  if (priority !== undefined && !TICKET_PRIORITIES.includes(priority)) return res.status(400).json({ error: 'Prioridade inválida.' });
  if (status !== undefined && !TICKET_STATUSES.includes(status)) return res.status(400).json({ error: 'Status inválido.' });
  db.prepare("UPDATE tickets SET title=?, description=?, priority=?, assignee=?, status=?, updated_at=datetime('now','localtime') WHERE id=?")
    .run(title !== undefined ? String(title).trim().slice(0, 200) : ticket.title,
      description !== undefined ? String(description).slice(0, 2000) : ticket.description,
      priority ?? ticket.priority, assignee !== undefined ? String(assignee).slice(0, 100) : ticket.assignee,
      status ?? ticket.status, ticket.id);
  audit(req, 'chamado_atualizado', `Chamado #${ticket.id} atualizado (status: ${status ?? ticket.status})`);
  res.json(db.prepare('SELECT * FROM tickets WHERE id = ?').get(ticket.id));
});

app.delete('/api/tickets/:id', requireAuth, requireRoles('Administrador', 'TI'), (req, res) => {
  const ticket = db.prepare('SELECT * FROM tickets WHERE id = ?').get(req.params.id);
  if (!ticket) return res.status(404).json({ error: 'Chamado não encontrado.' });
  db.prepare('DELETE FROM tickets WHERE id = ?').run(ticket.id);
  audit(req, 'chamado_excluido', `Chamado #${ticket.id} excluído`);
  res.json({ ok: true });
});

// ---------------------------------------------------------------------------
// Financeiro (valores em centavos no banco; API em reais)
// ---------------------------------------------------------------------------
app.get('/api/finance', requireAuth, requireRoles('Administrador', 'TI'), (req, res) => {
  const { status = '', type = '', category = '' } = req.query;
  if (status && !['pendente', 'pago'].includes(status)) return res.status(400).json({ error: 'Status inválido.' });
  if (type && !['receita', 'despesa'].includes(type)) return res.status(400).json({ error: 'Tipo inválido.' });
  let sql = `SELECT t.*, c.name AS client_name FROM transactions t LEFT JOIN clients c ON c.id = t.client_id WHERE 1=1`;
  const params = [];
  if (status) { sql += ' AND t.status = ?'; params.push(status); }
  if (type) { sql += ' AND t.type = ?'; params.push(type); }
  if (category) { sql += ' AND t.category = ?'; params.push(category); }
  sql += ' ORDER BY t.due_date DESC, t.id DESC';
  const rows = db.prepare(sql).all(...params).map(transactionRow);
  const t = db.prepare(
    `SELECT
       COALESCE(SUM(CASE WHEN type='receita' AND status='pago' THEN amount_cents END),0) AS receitasPagas,
       COALESCE(SUM(CASE WHEN type='receita' AND status='pendente' THEN amount_cents END),0) AS receitasAReceber,
       COALESCE(SUM(CASE WHEN type='despesa' AND status='pago' THEN amount_cents END),0) AS despesasPagas,
       COALESCE(SUM(CASE WHEN type='despesa' AND status='pendente' THEN amount_cents END),0) AS despesasAPagar
     FROM transactions`).get();
  res.json({ rows, totals: { receitasPagas: toReais(t.receitasPagas), receitasAReceber: toReais(t.receitasAReceber), despesasPagas: toReais(t.despesasPagas), despesasAPagar: toReais(t.despesasAPagar) } });
});

app.post('/api/finance', requireAuth, requireRoles('Administrador', 'TI'), (req, res) => {
  const { type, description, category, amount, due_date, client_id } = req.body || {};
  if (!['receita', 'despesa'].includes(type)) return res.status(400).json({ error: 'Tipo inválido (receita ou despesa).' });
  if (!description || !String(description).trim()) return res.status(400).json({ error: 'Informe a descrição.' });
  let cents;
  try { cents = parseMoney(amount, { allowZero: false }); } catch (e) { return res.status(400).json({ error: e.message }); }
  if (due_date && !isValidDate(due_date)) return res.status(400).json({ error: 'Data de vencimento inválida (AAAA-MM-DD).' });
  const clientId = client_id ? Number(client_id) : null;
  if (clientId && !db.prepare('SELECT id FROM clients WHERE id = ?').get(clientId)) {
    return res.status(400).json({ error: 'Cliente não encontrado.' });
  }
  const info = db.prepare('INSERT INTO transactions (type, description, category, amount, amount_cents, due_date, client_id) VALUES (?,?,?,?,?,?,?)')
    .run(type, String(description).trim().slice(0, 200), String(category || '').slice(0, 100), toReais(cents), cents, due_date || todayStr(), clientId);
  audit(req, 'lancamento_criado', `${type === 'receita' ? 'Receita' : 'Despesa'} "${description}" de ${brl(cents)} criada`);
  res.status(201).json(transactionRow(db.prepare('SELECT * FROM transactions WHERE id = ?').get(info.lastInsertRowid)));
});

app.put('/api/finance/:id/pay', requireAuth, requireRoles('Administrador', 'TI'), (req, res) => {
  const row = db.prepare('SELECT * FROM transactions WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ error: 'Lançamento não encontrado.' });
  if (row.status === 'pago') return res.status(400).json({ error: 'Este lançamento já está pago.' });
  db.prepare("UPDATE transactions SET status='pago', paid_at=datetime('now','localtime') WHERE id = ?").run(row.id);
  audit(req, 'baixa_financeira', `Baixa de "${row.description}" (${brl(row.amount_cents)})`);
  res.json(transactionRow(db.prepare('SELECT * FROM transactions WHERE id = ?').get(row.id)));
});

app.put('/api/finance/:id', requireAuth, requireRoles('Administrador', 'TI'), (req, res) => {
  const row = db.prepare('SELECT * FROM transactions WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ error: 'Lançamento não encontrado.' });
  const { description, category, amount, due_date, status } = req.body || {};
  let cents = row.amount_cents;
  if (amount !== undefined) {
    try { cents = parseMoney(amount, { allowZero: false }); } catch (e) { return res.status(400).json({ error: e.message }); }
  }
  if (due_date !== undefined && due_date && !isValidDate(due_date)) return res.status(400).json({ error: 'Data de vencimento inválida (AAAA-MM-DD).' });
  if (status !== undefined && !['pendente', 'pago'].includes(status)) return res.status(400).json({ error: 'Status inválido.' });
  if (description !== undefined && !String(description).trim()) return res.status(400).json({ error: 'Informe a descrição.' });
  db.prepare('UPDATE transactions SET description=?, category=?, amount=?, amount_cents=?, due_date=?, status=? WHERE id=?')
    .run(description !== undefined ? String(description).trim().slice(0, 200) : row.description,
      category !== undefined ? String(category).slice(0, 100) : row.category,
      toReais(cents), cents, due_date ?? row.due_date, status ?? row.status, row.id);
  audit(req, 'lancamento_atualizado', `Lançamento #${row.id} atualizado`);
  res.json(transactionRow(db.prepare('SELECT * FROM transactions WHERE id = ?').get(row.id)));
});

app.delete('/api/finance/:id', requireAuth, requireRoles('Administrador', 'TI'), (req, res) => {
  const row = db.prepare('SELECT * FROM transactions WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ error: 'Lançamento não encontrado.' });
  db.prepare('DELETE FROM transactions WHERE id = ?').run(row.id);
  audit(req, 'lancamento_excluido', `Lançamento "${row.description}" excluído`);
  res.json({ ok: true });
});

// ---------------------------------------------------------------------------
// Campo (ordens de serviço) — whitelist de campos por perfil
// ---------------------------------------------------------------------------
const FIELD_STATUSES = ['Agendada', 'Deslocamento', 'Execução', 'Concluída', 'Cancelada'];
app.get('/api/field', requireAuth, (req, res) => {
  if (req.user.role === 'Atendente') return res.status(403).json({ error: 'Atendentes não acessam o módulo de campo.' });
  let rows;
  if (req.user.role === 'Técnico') {
    rows = db.prepare(
      `SELECT f.*, c.name AS client_name FROM field_orders f LEFT JOIN clients c ON c.id = f.client_id
       WHERE f.technician = ? ORDER BY f.scheduled_date DESC`).all(req.user.username);
  } else {
    rows = db.prepare(
      `SELECT f.*, c.name AS client_name FROM field_orders f LEFT JOIN clients c ON c.id = f.client_id
       ORDER BY f.scheduled_date DESC`).all();
  }
  res.json(rows);
});

app.post('/api/field', requireAuth, requireRoles('Administrador', 'TI'), (req, res) => {
  const { client_id, title, technician, address, scheduled_date, scheduled_time, notes } = req.body || {};
  if (!title || !String(title).trim()) return res.status(400).json({ error: 'Informe o título da ordem.' });
  if (!technician || !String(technician).trim()) return res.status(400).json({ error: 'Informe o técnico responsável.' });
  const tech = db.prepare("SELECT id FROM users WHERE username = ? AND role = 'Técnico'").get(String(technician).trim());
  if (!tech) return res.status(400).json({ error: 'Técnico não encontrado (use o usuário de um Técnico cadastrado).' });
  if (scheduled_date && !isValidDate(scheduled_date)) return res.status(400).json({ error: 'Data inválida (AAAA-MM-DD).' });
  if (scheduled_time && !/^\d{2}:\d{2}$/.test(String(scheduled_time))) return res.status(400).json({ error: 'Hora inválida (HH:MM).' });
  const clientId = client_id ? Number(client_id) : null;
  if (clientId && !db.prepare('SELECT id FROM clients WHERE id = ?').get(clientId)) {
    return res.status(400).json({ error: 'Cliente não encontrado.' });
  }
  const info = db.prepare('INSERT INTO field_orders (client_id, title, technician, address, scheduled_date, scheduled_time, notes) VALUES (?,?,?,?,?,?,?)')
    .run(clientId, String(title).trim().slice(0, 200), String(technician).trim(), String(address || '').slice(0, 300), scheduled_date || todayStr(), scheduled_time || '', String(notes || '').slice(0, 2000));
  audit(req, 'ordem_criada', `Ordem de serviço "${title}" criada para ${technician}`);
  res.status(201).json(db.prepare('SELECT * FROM field_orders WHERE id = ?').get(info.lastInsertRowid));
});

app.put('/api/field/:id', requireAuth, (req, res) => {
  const order = db.prepare('SELECT * FROM field_orders WHERE id = ?').get(req.params.id);
  if (!order) return res.status(404).json({ error: 'Ordem não encontrada.' });
  if (req.user.role === 'Atendente') return res.status(403).json({ error: 'Sem permissão.' });
  if (req.user.role === 'Técnico') {
    if (order.technician !== req.user.username) {
      return res.status(403).json({ error: 'Você só pode atualizar as suas próprias ordens.' });
    }
    // Técnico: só status e observações.
    const forbidden = ['title', 'technician', 'client_id', 'address', 'scheduled_date', 'scheduled_time']
      .filter((f) => req.body?.[f] !== undefined);
    if (forbidden.length) {
      return res.status(403).json({ error: `Técnicos só podem alterar status e observações (campos não permitidos: ${forbidden.join(', ')}).` });
    }
    const { status, notes } = req.body || {};
    if (status !== undefined && !FIELD_STATUSES.includes(status)) return res.status(400).json({ error: 'Status inválido.' });
    db.prepare('UPDATE field_orders SET status=?, notes=? WHERE id=?')
      .run(status ?? order.status, notes !== undefined ? String(notes).slice(0, 2000) : order.notes, order.id);
    audit(req, 'ordem_atualizada', `Ordem #${order.id} atualizada pelo técnico (status: ${status ?? order.status})`);
    return res.json(db.prepare('SELECT * FROM field_orders WHERE id = ?').get(order.id));
  }
  // Administrador/TI: whitelist de campos.
  const { title, technician, address, scheduled_date, scheduled_time, status, notes } = req.body || {};
  if (status !== undefined && !FIELD_STATUSES.includes(status)) return res.status(400).json({ error: 'Status inválido.' });
  if (scheduled_date !== undefined && scheduled_date && !isValidDate(scheduled_date)) return res.status(400).json({ error: 'Data inválida (AAAA-MM-DD).' });
  if (scheduled_time !== undefined && scheduled_time && !/^\d{2}:\d{2}$/.test(String(scheduled_time))) return res.status(400).json({ error: 'Hora inválida (HH:MM).' });
  if (technician !== undefined) {
    const tech = db.prepare("SELECT id FROM users WHERE username = ? AND role = 'Técnico'").get(String(technician).trim());
    if (!tech) return res.status(400).json({ error: 'Técnico não encontrado (use o usuário de um Técnico cadastrado).' });
  }
  db.prepare('UPDATE field_orders SET title=?, technician=?, address=?, scheduled_date=?, scheduled_time=?, status=?, notes=? WHERE id=?')
    .run(title !== undefined ? String(title).trim().slice(0, 200) : order.title,
      technician !== undefined ? String(technician).trim() : order.technician,
      address !== undefined ? String(address).slice(0, 300) : order.address,
      scheduled_date ?? order.scheduled_date, scheduled_time ?? order.scheduled_time,
      status ?? order.status, notes !== undefined ? String(notes).slice(0, 2000) : order.notes, order.id);
  audit(req, 'ordem_atualizada', `Ordem #${order.id} atualizada (status: ${status ?? order.status})`);
  res.json(db.prepare('SELECT * FROM field_orders WHERE id = ?').get(order.id));
});

app.delete('/api/field/:id', requireAuth, requireRoles('Administrador', 'TI'), (req, res) => {
  const order = db.prepare('SELECT * FROM field_orders WHERE id = ?').get(req.params.id);
  if (!order) return res.status(404).json({ error: 'Ordem não encontrada.' });
  db.prepare('DELETE FROM field_orders WHERE id = ?').run(order.id);
  audit(req, 'ordem_excluida', `Ordem #${order.id} excluída`);
  res.json({ ok: true });
});

// ---------------------------------------------------------------------------
// Auditoria (somente Administrador/TI)
// ---------------------------------------------------------------------------
app.get('/api/audit', requireAuth, requireRoles('Administrador', 'TI'), (req, res) => {
  const limit = Math.min(Number(req.query.limit) || 200, 500);
  const rows = db.prepare('SELECT * FROM audit_log ORDER BY id DESC LIMIT ?').all(limit);
  res.json(rows);
});

// SPA fallback (rotas desconhecidas voltam para o app)
app.get('*', (req, res) => {
  if (req.path.startsWith('/api/')) return res.status(404).json({ error: 'Rota não encontrada.' });
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
  console.log(`Sistema de Gestão rodando em http://localhost:${PORT}`);
  console.log(`Banco de dados: ${DB_PATH}`);
  const users = db.prepare('SELECT COUNT(*) AS n FROM users').get().n;
  if (users === 0) console.log('Primeiro acesso: abra o endereço acima e crie a conta do dono.');
});
