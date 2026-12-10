/**
 * Sistema de Gestão — backend (Node.js + Express + SQLite)
 * Para empresas de telecomunicações e outros ramos de serviços.
 *
 * Funcionalidades: configuração inicial do dono, login com perfis
 * (Administrador, TI, Atendente, Técnico), 2FA via TOTP, bloqueio
 * permanente após 5 senhas erradas (só o dono desbloqueia), gestão de
 * usuários restrita, lista de IPs permitidos (registro + auditoria;
 * o bloqueio por IP é aplicado no firewall/servidor ao hospedar),
 * clientes, chamados, financeiro com mensalidades automáticas de
 * 12 meses, ordens de serviço de campo e registro de auditoria.
 *
 * Uso: npm install && npm start  →  http://localhost:3000
 * Variáveis de ambiente opcionais: PORT, SESSION_SECRET, DB_PATH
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

if (!process.env.SESSION_SECRET) {
  console.warn('[AVISO] SESSION_SECRET não definido — usando segredo temporário. Defina SESSION_SECRET no .env em produção.');
}

const app = express();
app.use(express.json({ limit: '1mb' }));
app.use(express.urlencoded({ extended: false }));
app.use(session({
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', maxAge: 8 * 60 * 60 * 1000 },
}));
app.use(express.static(path.join(__dirname, 'public')));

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
`);

// Lista de IPs permitidos (registro gerenciado pelo dono; o bloqueio por IP
// deve ser aplicado no firewall/servidor ao hospedar — ver README).
if (!db.prepare('SELECT value FROM settings WHERE key = ?').get('allowed_ips')) {
  db.prepare('INSERT INTO settings (key, value) VALUES (?, ?)').run('allowed_ips', '[]');
}

// ---------------------------------------------------------------------------
// Utilidades
// ---------------------------------------------------------------------------
function getUserById(id) {
  return db.prepare('SELECT id, username, role, is_owner, totp_enabled, locked, failed_attempts, created_at, created_by FROM users WHERE id = ?').get(id);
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
  const ip = req.headers['x-forwarded-for']?.split(',')[0]?.trim() || req.ip || req.socket?.remoteAddress || '';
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

/** Gera as 12 mensalidades de um cliente com plano. */
function generateInstallments(clientId, plan, monthlyValue, startDate) {
  const insert = db.prepare(
    'INSERT INTO transactions (type, description, category, amount, due_date, status, client_id, installment_number, installment_total) VALUES (?,?,?,?,?,?,?,?,?)');
  for (let i = 0; i < 12; i++) {
    insert.run('receita', `Mensalidade ${plan} (${i + 1}/12)`, 'Mensalidade',
      monthlyValue, addMonths(startDate, i), 'pendente', clientId, i + 1, 12);
  }
}

/** Ao trocar o plano, atualiza só as mensalidades futuras não pagas. */
function updateUnpaidInstallments(clientId, plan, monthlyValue) {
  const rows = db.prepare(
    `SELECT id, due_date FROM transactions
     WHERE client_id = ? AND category = 'Mensalidade' AND status = 'pendente' AND due_date >= ?`).all(clientId, todayStr());
  const upd = db.prepare('UPDATE transactions SET amount = ?, description = ? WHERE id = ?');
  rows.forEach((r, idx) => {
    upd.run(monthlyValue, `Mensalidade ${plan} (parcela ${r.installment_number || idx + 1}/12)`, r.id);
  });
  return rows.length;
}

// ---------------------------------------------------------------------------
// Autenticação e autorização
// ---------------------------------------------------------------------------
function requireAuth(req, res, next) {
  if (!req.session.userId) return res.status(401).json({ error: 'Não autenticado. Faça login.' });
  const user = getUserById(req.session.userId);
  if (!user) { req.session.destroy(() => {}); return res.status(401).json({ error: 'Sessão inválida.' }); }
  if (user.locked) return res.status(403).json({ error: 'Conta bloqueada. Peça ao dono do sistema para desbloquear.' });
  req.user = user;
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
 * Ações sensíveis exigem o código 2FA do próprio usuário atuante,
 * quando ele tem o 2FA ativado. O código vem no corpo: { totpCode }.
 */
function requireTotpForSensitive(req, res, next) {
  const full = db.prepare('SELECT totp_secret, totp_enabled FROM users WHERE id = ?').get(req.user.id);
  if (full && full.totp_enabled && full.totp_secret) {
    const code = String(req.body?.totpCode || '').trim();
    if (!code || !authenticator.check(code, full.totp_secret)) {
      return res.status(403).json({ error: 'Confirme com o código do aplicativo autenticador (2FA).' });
    }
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
  const hash = bcrypt.hashSync(String(password), 10);
  const info = db.prepare(
    'INSERT INTO users (username, password_hash, role, is_owner, created_by) VALUES (?, ?, ?, 1, ?)').run(String(username).trim(), hash, 'Administrador', 'configuração inicial');
  const user = getUserById(info.lastInsertRowid);
  req.session.userId = user.id;
  req.session.username = user.username;
  audit(req, 'setup', `Conta do dono criada (${user.username})`);
  res.json({ ok: true, user: publicUser(user), message: 'Conta do dono criada. Ative a verificação em duas etapas em Perfil > Segurança.' });
});

app.post('/api/auth/login', (req, res) => {
  const { username, password } = req.body || {};
  const user = getUserAuthByUsername(String(username || '').trim());
  if (!user) return res.status(401).json({ error: 'Usuário ou senha inválidos.' });
  if (user.locked) {
    audit(req, 'login_bloqueado', `Tentativa de login em conta bloqueada: ${user.username}`);
    return res.status(403).json({ error: 'Conta bloqueada. Peça ao dono do sistema para desbloquear.' });
  }
  if (!bcrypt.compareSync(String(password || ''), user.password_hash)) {
    const attempts = user.failed_attempts + 1;
    if (attempts >= MAX_FAILED_ATTEMPTS && !user.is_owner) {
      db.prepare('UPDATE users SET failed_attempts = ?, locked = 1 WHERE id = ?').run(attempts, user.id);
      audit(req, 'conta_bloqueada', `Conta ${user.username} bloqueada após ${attempts} senhas erradas`);
      return res.status(403).json({ error: 'Conta bloqueada após 5 senhas erradas. Somente o dono pode desbloquear.' });
    }
    db.prepare('UPDATE users SET failed_attempts = ? WHERE id = ?').run(attempts, user.id);
    audit(req, 'login_falhou', `Senha errada para ${user.username} (${attempts}/${MAX_FAILED_ATTEMPTS})`);
    return res.status(401).json({ error: `Usuário ou senha inválidos. Tentativa ${attempts} de ${MAX_FAILED_ATTEMPTS}.` });
  }
  db.prepare('UPDATE users SET failed_attempts = 0 WHERE id = ?').run(user.id);
  // 2FA obrigatório para Administrador/TI com TOTP ativado
  if (user.totp_enabled && user.totp_secret) {
    req.session.pending2fa = user.id;
    return res.json({ ok: true, require2fa: true, message: 'Digite o código do aplicativo autenticador.' });
  }
  req.session.userId = user.id;
  req.session.username = user.username;
  audit(req, 'login', `Login de ${user.username} (${user.role})`);
  res.json({ ok: true, user: publicUser(getUserById(user.id)), requireTotpSetup: (user.role === 'Administrador' || user.role === 'TI') && !user.totp_enabled });
});

app.post('/api/auth/2fa', (req, res) => {
  const pendingId = req.session.pending2fa;
  if (!pendingId) return res.status(400).json({ error: 'Nenhuma verificação de dois fatores pendente.' });
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(pendingId);
  if (!user || !user.totp_secret) return res.status(400).json({ error: 'Verificação indisponível.' });
  const code = String(req.body?.code || '').trim();
  if (!authenticator.check(code, user.totp_secret)) {
    audit(req, '2fa_falhou', `Código 2FA inválido para ${user.username}`);
    return res.status(401).json({ error: 'Código inválido. Tente novamente.' });
  }
  delete req.session.pending2fa;
  req.session.userId = user.id;
  req.session.username = user.username;
  audit(req, 'login_2fa', `Login com 2FA de ${user.username} (${user.role})`);
  res.json({ ok: true, user: publicUser(getUserById(user.id)) });
});

/** Gera o segredo TOTP (o dono/usuário escaneia o QR no app autenticador). */
app.post('/api/auth/totp/setup', requireAuth, (req, res) => {
  const full = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
  if (full.totp_enabled) return res.json({ ok: true, alreadyEnabled: true });
  const secret = authenticator.generateSecret();
  db.prepare('UPDATE users SET totp_secret = ? WHERE id = ?').run(secret, req.user.id);
  const otpauthUrl = authenticator.keyuri(req.user.username, 'Sistema de Gestão', secret);
  res.json({ ok: true, secret, otpauthUrl });
});

app.post('/api/auth/totp/confirm', requireAuth, (req, res) => {
  const full = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
  const code = String(req.body?.code || '').trim();
  if (!full.totp_secret || !authenticator.check(code, full.totp_secret)) {
    return res.status(401).json({ error: 'Código inválido. Confira o aplicativo autenticador.' });
  }
  db.prepare('UPDATE users SET totp_enabled = 1 WHERE id = ?').run(req.user.id);
  audit(req, '2fa_ativado', `2FA ativado por ${req.user.username}`);
  res.json({ ok: true });
});

app.post('/api/auth/totp/disable', requireAuth, requireOwner, (req, res) => {
  // Só o dono desativa o próprio 2FA, confirmando com o código atual.
  const full = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
  const code = String(req.body?.code || '').trim();
  if (full.totp_enabled && !authenticator.check(code, full.totp_secret)) {
    return res.status(401).json({ error: 'Código 2FA inválido.' });
  }
  db.prepare('UPDATE users SET totp_enabled = 0, totp_secret = NULL WHERE id = ?').run(req.user.id);
  audit(req, '2fa_desativado', `2FA desativado por ${req.user.username}`);
  res.json({ ok: true });
});

app.post('/api/auth/logout', (req, res) => {
  audit(req, 'logout', `Logout de ${req.session.username || ''}`);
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

/** Desbloqueio: só o dono, confirmando a própria senha + código 2FA. */
app.post('/api/users/:id/unlock', requireAuth, requireOwner, (req, res) => {
  const target = getUserById(req.params.id);
  if (!target) return res.status(404).json({ error: 'Usuário não encontrado.' });
  if (!target.locked) return res.status(400).json({ error: 'A conta não está bloqueada.' });
  const owner = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
  if (!bcrypt.compareSync(String(req.body?.password || ''), owner.password_hash)) {
    return res.status(401).json({ error: 'Senha do dono incorreta.' });
  }
  if (owner.totp_enabled && owner.totp_secret) {
    const code = String(req.body?.totpCode || '').trim();
    if (!authenticator.check(code, owner.totp_secret)) return res.status(401).json({ error: 'Código 2FA do dono inválido.' });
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

app.put('/api/settings/ips', requireAuth, requireOwner, (req, res) => {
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
  const overdue = db.prepare("SELECT COUNT(*) AS n, COALESCE(SUM(amount),0) AS total FROM transactions WHERE type='receita' AND status='pendente' AND due_date < ?").get(today);
  const month = today.slice(0, 7);
  const revenue = db.prepare("SELECT COALESCE(SUM(amount),0) AS total FROM transactions WHERE type='receita' AND status='pago' AND strftime('%Y-%m', paid_at) = ?").get(month).total;
  const toReceive = db.prepare("SELECT COALESCE(SUM(amount),0) AS total FROM transactions WHERE type='receita' AND status='pendente' AND strftime('%Y-%m', due_date) = ?").get(month).total;
  const recentTickets = isTech ? [] : db.prepare(
    `SELECT t.*, c.name AS client_name FROM tickets t LEFT JOIN clients c ON c.id = t.client_id
     ORDER BY t.created_at DESC LIMIT 5`).all();
  const myOrders = isTech
    ? db.prepare("SELECT * FROM field_orders WHERE technician = ? AND status NOT IN ('Concluída','Cancelada') ORDER BY scheduled_date LIMIT 5").all(req.user.username)
    : [];
  res.json({ clientsActive, ticketsOpen, visitsToday, overdueCount: overdue.n, overdueTotal: overdue.total, revenueMonth: revenue, toReceiveMonth: toReceive, recentTickets, myOrders });
});

// ---------------------------------------------------------------------------
// Clientes
// ---------------------------------------------------------------------------
const canManageClients = requireRoles('Administrador', 'TI', 'Atendente');
app.get('/api/clients', requireAuth, requireRoles('Administrador', 'TI', 'Atendente'), (req, res) => {
  const { search = '', status = '' } = req.query;
  let sql = 'SELECT * FROM clients WHERE 1=1';
  const params = [];
  if (search) { sql += ' AND (name LIKE ? OR document LIKE ? OR phone LIKE ?)'; params.push(`%${search}%`, `%${search}%`, `%${search}%`); }
  if (status) { sql += ' AND status = ?'; params.push(status); }
  sql += ' ORDER BY name';
  res.json(db.prepare(sql).all(...params));
});

app.get('/api/clients/:id', requireAuth, requireRoles('Administrador', 'TI', 'Atendente'), (req, res) => {
  const client = db.prepare('SELECT * FROM clients WHERE id = ?').get(req.params.id);
  if (!client) return res.status(404).json({ error: 'Cliente não encontrado.' });
  const installments = db.prepare("SELECT * FROM transactions WHERE client_id = ? AND category = 'Mensalidade' ORDER BY due_date").all(client.id);
  res.json({ ...client, installments });
});

app.post('/api/clients', requireAuth, canManageClients, (req, res) => {
  const { name, document, phone, email, address, plan, monthly_value, status } = req.body || {};
  if (!name || !String(name).trim()) return res.status(400).json({ error: 'Informe o nome do cliente.' });
  const value = Number(monthly_value) || 0;
  const info = db.prepare(
    'INSERT INTO clients (name, document, phone, email, address, plan, monthly_value, status) VALUES (?,?,?,?,?,?,?,?)')
    .run(String(name).trim(), document || '', phone || '', email || '', address || '', plan || '', value, status || 'Ativo');
  const client = db.prepare('SELECT * FROM clients WHERE id = ?').get(info.lastInsertRowid);
  if (plan && value > 0) {
    generateInstallments(client.id, plan, value, todayStr());
    audit(req, 'cliente_criado', `Cliente ${client.name} criado com plano ${plan} (12 mensalidades de R$ ${value.toFixed(2)})`);
  } else {
    audit(req, 'cliente_criado', `Cliente ${client.name} criado`);
  }
  res.status(201).json(client);
});

app.put('/api/clients/:id', requireAuth, canManageClients, (req, res) => {
  const client = db.prepare('SELECT * FROM clients WHERE id = ?').get(req.params.id);
  if (!client) return res.status(404).json({ error: 'Cliente não encontrado.' });
  const { name, document, phone, email, address, plan, monthly_value, status } = req.body || {};
  const value = monthly_value !== undefined ? Number(monthly_value) || 0 : client.monthly_value;
  const newPlan = plan !== undefined ? plan : client.plan;
  const planChanged = newPlan !== client.plan || value !== client.monthly_value;
  db.prepare('UPDATE clients SET name=?, document=?, phone=?, email=?, address=?, plan=?, monthly_value=?, status=? WHERE id=?')
    .run(name ?? client.name, document ?? client.document, phone ?? client.phone, email ?? client.email,
      address ?? client.address, newPlan, value, status ?? client.status, client.id);
  if (planChanged && newPlan && value > 0) {
    const existing = db.prepare("SELECT COUNT(*) AS n FROM transactions WHERE client_id = ? AND category = 'Mensalidade'").get(client.id).n;
    if (existing === 0) {
      generateInstallments(client.id, newPlan, value, todayStr());
    } else {
      const updated = updateUnpaidInstallments(client.id, newPlan, value);
      audit(req, 'plano_alterado', `Plano de ${client.name} alterado: ${updated} mensalidades futuras atualizadas para R$ ${value.toFixed(2)} (pagas intactas)`);
    }
  }
  audit(req, 'cliente_atualizado', `Cliente ${client.name} atualizado`);
  res.json(db.prepare('SELECT * FROM clients WHERE id = ?').get(client.id));
});

app.delete('/api/clients/:id', requireAuth, requireRoles('Administrador', 'TI'), (req, res) => {
  const client = db.prepare('SELECT * FROM clients WHERE id = ?').get(req.params.id);
  if (!client) return res.status(404).json({ error: 'Cliente não encontrado.' });
  db.prepare('DELETE FROM clients WHERE id = ?').run(client.id);
  audit(req, 'cliente_excluido', `Cliente ${client.name} excluído`);
  res.json({ ok: true });
});

// ---------------------------------------------------------------------------
// Chamados
// ---------------------------------------------------------------------------
const canTickets = requireRoles('Administrador', 'TI', 'Atendente');
app.get('/api/tickets', requireAuth, canTickets, (req, res) => {
  const { status = '', priority = '' } = req.query;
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
  const info = db.prepare('INSERT INTO tickets (client_id, title, description, priority, assignee) VALUES (?,?,?,?,?)')
    .run(client_id || null, String(title).trim(), description || '', priority || 'Média', assignee || '');
  audit(req, 'chamado_criado', `Chamado "${title}" aberto`);
  res.status(201).json(db.prepare('SELECT * FROM tickets WHERE id = ?').get(info.lastInsertRowid));
});

app.put('/api/tickets/:id', requireAuth, canTickets, (req, res) => {
  const ticket = db.prepare('SELECT * FROM tickets WHERE id = ?').get(req.params.id);
  if (!ticket) return res.status(404).json({ error: 'Chamado não encontrado.' });
  const { title, description, priority, assignee, status } = req.body || {};
  db.prepare("UPDATE tickets SET title=?, description=?, priority=?, assignee=?, status=?, updated_at=datetime('now','localtime') WHERE id=?")
    .run(title ?? ticket.title, description ?? ticket.description, priority ?? ticket.priority,
      assignee ?? ticket.assignee, status ?? ticket.status, ticket.id);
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
// Financeiro
// ---------------------------------------------------------------------------
app.get('/api/finance', requireAuth, requireRoles('Administrador', 'TI'), (req, res) => {
  const { status = '', type = '', category = '' } = req.query;
  let sql = `SELECT t.*, c.name AS client_name FROM transactions t LEFT JOIN clients c ON c.id = t.client_id WHERE 1=1`;
  const params = [];
  if (status) { sql += ' AND t.status = ?'; params.push(status); }
  if (type) { sql += ' AND t.type = ?'; params.push(type); }
  if (category) { sql += ' AND t.category = ?'; params.push(category); }
  sql += ' ORDER BY t.due_date DESC, t.id DESC';
  const rows = db.prepare(sql).all(...params);
  const totals = db.prepare(
    `SELECT
       COALESCE(SUM(CASE WHEN type='receita' AND status='pago' THEN amount END),0) AS receitasPagas,
       COALESCE(SUM(CASE WHEN type='receita' AND status='pendente' THEN amount END),0) AS receitasAReceber,
       COALESCE(SUM(CASE WHEN type='despesa' AND status='pago' THEN amount END),0) AS despesasPagas,
       COALESCE(SUM(CASE WHEN type='despesa' AND status='pendente' THEN amount END),0) AS despesasAPagar
     FROM transactions`).get();
  res.json({ rows, totals });
});

app.post('/api/finance', requireAuth, requireRoles('Administrador', 'TI'), (req, res) => {
  const { type, description, category, amount, due_date, client_id } = req.body || {};
  if (!['receita', 'despesa'].includes(type)) return res.status(400).json({ error: 'Tipo inválido (receita ou despesa).' });
  if (!description || !Number(amount)) return res.status(400).json({ error: 'Informe descrição e valor.' });
  const info = db.prepare('INSERT INTO transactions (type, description, category, amount, due_date, client_id) VALUES (?,?,?,?,?,?)')
    .run(type, String(description).trim(), category || '', Number(amount), due_date || todayStr(), client_id || null);
  audit(req, 'lancamento_criado', `${type === 'receita' ? 'Receita' : 'Despesa'} "${description}" de R$ ${Number(amount).toFixed(2)} criada`);
  res.status(201).json(db.prepare('SELECT * FROM transactions WHERE id = ?').get(info.lastInsertRowid));
});

app.put('/api/finance/:id/pay', requireAuth, requireRoles('Administrador', 'TI'), (req, res) => {
  const row = db.prepare('SELECT * FROM transactions WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ error: 'Lançamento não encontrado.' });
  db.prepare("UPDATE transactions SET status='pago', paid_at=datetime('now','localtime') WHERE id = ?").run(row.id);
  audit(req, 'baixa_financeira', `Baixa de "${row.description}" (R$ ${row.amount.toFixed(2)})`);
  res.json(db.prepare('SELECT * FROM transactions WHERE id = ?').get(row.id));
});

app.put('/api/finance/:id', requireAuth, requireRoles('Administrador', 'TI'), (req, res) => {
  const row = db.prepare('SELECT * FROM transactions WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ error: 'Lançamento não encontrado.' });
  const { description, category, amount, due_date, status } = req.body || {};
  db.prepare('UPDATE transactions SET description=?, category=?, amount=?, due_date=?, status=? WHERE id=?')
    .run(description ?? row.description, category ?? row.category, amount !== undefined ? Number(amount) : row.amount,
      due_date ?? row.due_date, status ?? row.status, row.id);
  audit(req, 'lancamento_atualizado', `Lançamento #${row.id} atualizado`);
  res.json(db.prepare('SELECT * FROM transactions WHERE id = ?').get(row.id));
});

app.delete('/api/finance/:id', requireAuth, requireRoles('Administrador', 'TI'), (req, res) => {
  const row = db.prepare('SELECT * FROM transactions WHERE id = ?').get(req.params.id);
  if (!row) return res.status(404).json({ error: 'Lançamento não encontrado.' });
  db.prepare('DELETE FROM transactions WHERE id = ?').run(row.id);
  audit(req, 'lancamento_excluido', `Lançamento "${row.description}" excluído`);
  res.json({ ok: true });
});

// ---------------------------------------------------------------------------
// Campo (ordens de serviço)
// ---------------------------------------------------------------------------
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
  if (!title || !technician) return res.status(400).json({ error: 'Informe o título e o técnico responsável.' });
  const info = db.prepare('INSERT INTO field_orders (client_id, title, technician, address, scheduled_date, scheduled_time, notes) VALUES (?,?,?,?,?,?,?)')
    .run(client_id || null, String(title).trim(), String(technician).trim(), address || '', scheduled_date || todayStr(), scheduled_time || '', notes || '');
  audit(req, 'ordem_criada', `Ordem de serviço "${title}" criada para ${technician}`);
  res.status(201).json(db.prepare('SELECT * FROM field_orders WHERE id = ?').get(info.lastInsertRowid));
});

app.put('/api/field/:id', requireAuth, (req, res) => {
  const order = db.prepare('SELECT * FROM field_orders WHERE id = ?').get(req.params.id);
  if (!order) return res.status(404).json({ error: 'Ordem não encontrada.' });
  if (req.user.role === 'Técnico' && order.technician !== req.user.username) {
    return res.status(403).json({ error: 'Você só pode atualizar as suas próprias ordens.' });
  }
  if (req.user.role === 'Atendente') return res.status(403).json({ error: 'Sem permissão.' });
  const { title, technician, address, scheduled_date, scheduled_time, status, notes } = req.body || {};
  db.prepare('UPDATE field_orders SET title=?, technician=?, address=?, scheduled_date=?, scheduled_time=?, status=?, notes=? WHERE id=?')
    .run(title ?? order.title, technician ?? order.technician, address ?? order.address,
      scheduled_date ?? order.scheduled_date, scheduled_time ?? order.scheduled_time,
      status ?? order.status, notes ?? order.notes, order.id);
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
