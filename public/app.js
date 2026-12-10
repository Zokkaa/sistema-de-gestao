/* Sistema de Gestão — frontend (SPA em JS puro) */
'use strict';

const $ = (s) => document.querySelector(s);
const state = { user: null, view: 'dashboard' };
const BRL = (v) => (Number(v) || 0).toLocaleString('pt-BR', { style: 'currency', currency: 'BRL' });
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

let csrfToken = null;
async function getCsrfToken() {
  if (csrfToken) return csrfToken;
  const res = await fetch('/api/csrf-token');
  const data = await res.json().catch(() => ({}));
  csrfToken = data.csrfToken || null;
  return csrfToken;
}

async function api(path, opts = {}) {
  const method = (opts.method || 'GET').toUpperCase();
  const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
  if (method !== 'GET') {
    const token = await getCsrfToken();
    if (token) headers['X-CSRF-Token'] = token;
  }
  const res = await fetch(path, { headers, ...opts });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    // Token CSRF rotacionado (ex.: após login): busca um novo e tenta de novo.
    if (res.status === 403 && /CSRF/i.test(data.error || '') && !opts._csrfRetried) {
      csrfToken = null;
      return api(path, { ...opts, _csrfRetried: true });
    }
    throw new Error(data.error || 'Erro na requisição.');
  }
  return data;
}

function show(id) {
  document.querySelectorAll('.screen').forEach((el) => el.classList.add('hidden'));
  $(id).classList.remove('hidden');
}

async function boot() {
  try {
    const st = await api('/api/status');
    if (st.needsSetup) { show('#screen-setup'); return; }
    if (st.loggedIn) { state.user = st.user; enterApp(); return; }
    show('#screen-login');
  } catch (e) { show('#screen-login'); }
}

// ------------------------- Auth -------------------------
$('#form-setup').addEventListener('submit', async (e) => {
  e.preventDefault();
  const f = new FormData(e.target);
  if (f.get('password') !== f.get('password2')) { $('#setup-error').textContent = 'As senhas não conferem.'; return; }
  try {
    const r = await api('/api/setup', { method: 'POST', body: JSON.stringify({ username: f.get('username'), password: f.get('password') }) });
    state.user = r.user;
    if (r.requireTotpSetup) {
      alert('Conta do dono criada! Agora ative a verificação em duas etapas para liberar o acesso.');
      await loadTotpSetup();
      show('#screen-totp');
      return;
    }
    enterApp();
  } catch (err) { $('#setup-error').textContent = err.message; }
});

$('#form-login').addEventListener('submit', async (e) => {
  e.preventDefault();
  const f = new FormData(e.target);
  try {
    const r = await api('/api/auth/login', { method: 'POST', body: JSON.stringify({ username: f.get('username'), password: f.get('password') }) });
    if (r.require2fa) { show('#screen-2fa'); return; }
    if (r.requireTotpSetup) { await loadTotpSetup(); show('#screen-totp'); return; }
    state.user = r.user;
    enterApp();
  } catch (err) { $('#login-error').textContent = err.message; }
});

$('#form-2fa').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    const r = await api('/api/auth/2fa', { method: 'POST', body: JSON.stringify({ code: new FormData(e.target).get('code') }) });
    state.user = r.user; enterApp();
  } catch (err) { $('#2fa-error').textContent = err.message; }
});

async function loadTotpSetup() {
  try {
    const r = await api('/api/auth/totp/setup', { method: 'POST', body: '{}' });
    if (r.alreadyEnabled) { enterApp(); return; }
    $('#totp-secret').textContent = r.secret;
    $('#totp-qr').innerHTML = `<img src="https://api.qrserver.com/v1/create-qr-code/?size=180x180&data=${encodeURIComponent(r.otpauthUrl)}" alt="QR Code do autenticador" onerror="this.remove()">`;
  } catch (err) { $('#totp-error').textContent = err.message; }
}

$('#form-totp').addEventListener('submit', async (e) => {
  e.preventDefault();
  try {
    await api('/api/auth/totp/confirm', { method: 'POST', body: JSON.stringify({ code: new FormData(e.target).get('code') }) });
    alert('2FA ativado com sucesso!');
    enterApp();
  } catch (err) { $('#totp-error').textContent = err.message; }
});

$('#btn-logout').addEventListener('click', async () => {
  await api('/api/auth/logout', { method: 'POST', body: '{}' }).catch(() => {});
  state.user = null; csrfToken = null; location.reload();
});

// ------------------------- Navegação -------------------------
const NAV = [
  { id: 'dashboard', label: '📊 Painel', roles: ['Administrador', 'TI', 'Atendente', 'Técnico'] },
  { id: 'clients', label: '👥 Clientes', roles: ['Administrador', 'TI', 'Atendente'] },
  { id: 'tickets', label: '🎫 Chamados', roles: ['Administrador', 'TI', 'Atendente'] },
  { id: 'finance', label: '💰 Financeiro', roles: ['Administrador', 'TI'] },
  { id: 'field', label: '🔧 Campo', roles: ['Administrador', 'TI', 'Técnico'] },
  { id: 'users', label: '👤 Equipe', roles: ['Administrador', 'TI'] },
  { id: 'audit', label: '📋 Auditoria', roles: ['Administrador', 'TI'] },
  { id: 'settings', label: '🛡️ Segurança', roles: ['Administrador', 'TI'] },
];

function enterApp() {
  show('#screen-app');
  $('#user-badge').textContent = ` — ${state.user.username} (${state.user.role})`;
  $('#main-nav').innerHTML = NAV.filter((n) => n.roles.includes(state.user.role))
    .map((n) => `<button data-view="${n.id}" class="${state.view === n.id ? 'active' : ''}">${n.label}</button>`).join('');
  document.querySelectorAll('#main-nav button').forEach((b) => b.addEventListener('click', () => go(b.dataset.view)));
  go(state.view);
}
function go(view) { state.view = view; document.querySelectorAll('#main-nav button').forEach((b) => b.classList.toggle('active', b.dataset.view === view)); VIEWS[view](); }

// ------------------------- Modal -------------------------
let modalConfirm = null;
function openModal(title, bodyHtml, onConfirm) {
  $('#modal-title').textContent = title;
  $('#modal-body').innerHTML = bodyHtml;
  modalConfirm = onConfirm;
  $('#modal').classList.remove('hidden');
}
function closeModal() { $('#modal').classList.add('hidden'); modalConfirm = null; }
$('#modal-cancel').addEventListener('click', closeModal);
$('#modal-confirm').addEventListener('click', async () => { if (modalConfirm) await modalConfirm(); });
const field = (label, name, value = '', type = 'text', extra = '') => `<label>${label} <input type="${type}" name="${name}" value="${esc(value)}" ${extra}></label>`;
const selectField = (label, name, options, value = '') => `<label>${esc(label)} <select name="${esc(name)}">${options.map((o) => `<option ${o === value ? 'selected' : ''}>${esc(o)}</option>`).join('')}</select></label>`;
const formData = (sel) => Object.fromEntries(new FormData($(sel)).entries());
const totpField = () => (state.user?.totp_enabled ? field('Código 2FA (obrigatório para esta ação)', 'totpCode', '', 'text', 'inputmode="numeric"') : '');

// ------------------------- Views -------------------------
const VIEWS = {
  async dashboard() {
    const d = await api('/api/dashboard');
    $('#view').innerHTML = `<h2>Painel</h2>
      <div class="cards">
        <div class="card"><div class="num">${d.clientsActive}</div><div class="label">Clientes ativos</div></div>
        <div class="card"><div class="num">${d.ticketsOpen}</div><div class="label">Chamados abertos</div></div>
        <div class="card"><div class="num">${d.visitsToday}</div><div class="label">Visitas de campo hoje</div></div>
        <div class="card"><div class="num">${d.overdueCount}</div><div class="label">Contas vencidas (${BRL(d.overdueTotal)})</div></div>
        <div class="card"><div class="num">${BRL(d.revenueMonth)}</div><div class="label">Receita do mês (paga)</div></div>
        <div class="card"><div class="num">${BRL(d.toReceiveMonth)}</div><div class="label">A receber no mês</div></div>
      </div>
      ${d.myOrders.length ? `<div class="panel"><h3>Suas ordens de hoje</h3>${d.myOrders.map((o) => `<p>🔧 ${esc(o.title)} — ${esc(o.scheduled_date)} ${esc(o.scheduled_time || '')} — ${esc(o.status)}</p>`).join('')}</div>` : ''}
      ${d.recentTickets.length ? `<div class="panel"><h3>Chamados recentes</h3><table><tr><th>#</th><th>Título</th><th>Cliente</th><th>Prioridade</th><th>Status</th></tr>
        ${d.recentTickets.map((t) => `<tr><td>${t.id}</td><td>${esc(t.title)}</td><td>${esc(t.client_name || '-')}</td><td>${esc(t.priority)}</td><td>${esc(t.status)}</td></tr>`).join('')}</table></div>` : ''}`;
  },

  async clients() {
    const rows = await api('/api/clients');
    $('#view').innerHTML = `<h2>Clientes</h2>
      <div class="toolbar"><input id="q" placeholder="Buscar por nome, CPF/CNPJ ou telefone..." oninput="VIEWS.clientsFilter(this.value)">
      <button class="btn primary" onclick="clientForm()">+ Novo cliente</button></div>
      <div class="panel"><table><tr><th>Nome</th><th>Documento</th><th>Telefone</th><th>Plano</th><th>Mensalidade</th><th>Status</th><th></th></tr>
      <tbody id="clients-body">${rows.map(clientRow).join('')}</tbody></table></div>`;
    window._clients = rows;
  },
  clientsFilter(q) {
    const rows = (window._clients || []).filter((c) => !q || [c.name, c.document, c.phone].join(' ').toLowerCase().includes(q.toLowerCase()));
    document.getElementById('clients-body').innerHTML = rows.map(clientRow).join('');
  },

  async tickets() {
    const rows = await api('/api/tickets');
    const clients = await api('/api/clients');
    $('#view').innerHTML = `<h2>Chamados</h2>
      <div class="toolbar"><button class="btn primary" onclick="ticketForm()">+ Novo chamado</button></div>
      <div class="panel"><table><tr><th>#</th><th>Título</th><th>Cliente</th><th>Prioridade</th><th>Responsável</th><th>Status</th><th></th></tr>
      ${rows.map((t) => `<tr><td>${t.id}</td><td>${esc(t.title)}</td><td>${esc(t.client_name || '-')}</td><td>${esc(t.priority)}</td><td>${esc(t.assignee || '-')}</td><td><span class="badge ${t.status === 'Aberto' ? 'red' : t.status === 'Resolvido' ? 'green' : t.status === 'Fechado' ? 'gray' : 'amber'}">${esc(t.status)}</span></td>
      <td><button class="btn small" onclick="ticketForm(${t.id})">Editar</button> <button class="btn small danger" onclick="delTicket(${t.id})">Excluir</button></td></tr>`).join('')}</table></div>`;
    window._tickets = rows; window._clients = clients;
  },

  async finance() {
    const { rows, totals } = await api('/api/finance');
    $('#view').innerHTML = `<h2>Financeiro</h2>
      <div class="cards">
        <div class="card"><div class="num">${BRL(totals.receitasPagas)}</div><div class="label">Receitas pagas</div></div>
        <div class="card"><div class="num">${BRL(totals.receitasAReceber)}</div><div class="label">Receitas a receber</div></div>
        <div class="card"><div class="num">${BRL(totals.despesasPagas)}</div><div class="label">Despesas pagas</div></div>
        <div class="card"><div class="num">${BRL(totals.despesasAPagar)}</div><div class="label">Despesas a pagar</div></div>
      </div>
      <div class="toolbar">
        <select id="f-filter" onchange="VIEWS.finance()"><option value="">Todas as categorias</option><option>Mensalidade</option></select>
        <button class="btn primary" onclick="financeForm()">+ Lançamento</button>
      </div>
      <div class="panel"><table><tr><th>Descrição</th><th>Categoria</th><th>Vencimento</th><th>Valor</th><th>Status</th><th></th></tr>
      ${rows.map((r) => `<tr><td>${esc(r.description)}${r.client_name ? ` <span class="muted">(${esc(r.client_name)})</span>` : ''}</td><td>${esc(r.category || '-')}</td><td>${esc(r.due_date || '-')}</td>
      <td style="color:${r.type === 'receita' ? 'var(--green)' : 'var(--red)'}">${r.type === 'receita' ? '+' : '-'} ${BRL(r.amount)}</td>
      <td><span class="badge ${r.status === 'pago' ? 'green' : (r.due_date && r.due_date < new Date().toISOString().slice(0, 10) ? 'red' : 'amber')}">${r.status === 'pago' ? 'Pago' : 'Pendente'}</span></td>
      <td>${r.status === 'pendente' ? `<button class="btn small" onclick="payFinance(${r.id})">Dar baixa</button>` : ''} <button class="btn small danger" onclick="delFinance(${r.id})">Excluir</button></td></tr>`).join('')}</table></div>`;
  },

  async field() {
    const rows = await api('/api/field');
    const isTech = state.user.role === 'Técnico';
    $('#view').innerHTML = `<h2>Ordens de serviço — Campo</h2>
      ${isTech ? '' : `<div class="toolbar"><button class="btn primary" onclick="fieldForm()">+ Nova ordem</button></div>`}
      <div class="panel"><table><tr><th>Título</th><th>Cliente</th><th>Técnico</th><th>Data</th><th>Status</th><th></th></tr>
      ${rows.map((o) => `<tr><td>${esc(o.title)}</td><td>${esc(o.client_name || '-')}</td><td>${esc(o.technician)}</td><td>${esc(o.scheduled_date)} ${esc(o.scheduled_time || '')}</td>
      <td><span class="badge ${o.status === 'Concluída' ? 'green' : o.status === 'Cancelada' ? 'gray' : 'blue'}">${esc(o.status)}</span></td>
      <td><button class="btn small" onclick="fieldForm(${o.id})">Editar</button>${isTech ? '' : ` <button class="btn small danger" onclick="delField(${o.id})">Excluir</button>`}</td></tr>`).join('')}</table></div>`;
    window._field = rows;
  },

  async users() {
    const rows = await api('/api/users');
    $('#view').innerHTML = `<h2>Equipe — usuários do sistema</h2>
      <p class="muted">Somente Administrador e TI veem esta área. Criar, excluir e mudar perfil exigem o código 2FA do responsável.</p>
      <div class="toolbar"><button class="btn primary" onclick="userForm()">+ Novo usuário</button></div>
      <div class="panel"><table><tr><th>Usuário</th><th>Perfil</th><th>2FA</th><th>Status</th><th></th></tr>
      ${rows.map((u) => `<tr><td>${esc(u.username)}${u.is_owner ? ' 👑 (dono)' : ''}</td><td>${esc(u.role)}</td><td>${u.totp_enabled ? 'Ativo' : 'Inativo'}</td>
      <td><span class="badge ${u.locked ? 'red' : 'green'}">${u.locked ? `Bloqueado (${u.failed_attempts} tentativas)` : 'Ativo'}</span></td>
      <td>${u.locked && state.user.is_owner ? `<button class="btn small" onclick="unlockUser(${u.id}, '${esc(u.username)}')">Desbloquear</button>` : ''}
      ${!u.is_owner ? `<button class="btn small" onclick="userForm(${u.id})">Editar</button> <button class="btn small danger" onclick="delUser(${u.id}, '${esc(u.username)}')">Excluir</button>` : ''}</td></tr>`).join('')}</table></div>`;
    window._users = rows;
  },

  async audit() {
    const rows = await api('/api/audit?limit=200');
    $('#view').innerHTML = `<h2>Registro de auditoria</h2>
      <p class="muted">Quem entrou, quando e o que cada usuário fez — incluindo o IP registrado da tentativa.</p>
      <div class="panel"><table><tr><th>Data/hora</th><th>Usuário</th><th>Ação</th><th>Detalhes</th><th>IP</th></tr>
      ${rows.map((r) => `<tr><td>${esc(r.created_at)}</td><td>${esc(r.username || '-')}</td><td>${esc(r.action)}</td><td>${esc(r.details || '')}</td><td>${esc(r.ip || '-')}</td></tr>`).join('')}</table></div>`;
  },

  async settings() {
    const owner = state.user.is_owner;
    let ips = [];
    if (owner) { try { ips = (await api('/api/settings/ips')).allowedIps; } catch (e) { /* TI não pode ver */ } }
    $('#view').innerHTML = `<h2>🛡️ Segurança</h2>
      <div class="panel"><h3>Verificação em duas etapas (2FA)</h3>
        <p class="muted">Status: <strong>${state.user.totp_enabled ? 'Ativado' : 'Inativo'}</strong>. ${state.user.totp_enabled ? 'Seu login exige o código do aplicativo autenticador.' : ''}</p>
        ${state.user.totp_enabled ? '' : `<button class="btn primary" onclick="setup2faFromApp()">Ativar 2FA</button>`}
      </div>
      ${owner ? `<div class="panel"><h3>IPs permitidos da empresa</h3>
        <p class="muted">Cadastre aqui os IPs fixos da empresa. <strong>Importante:</strong> este sistema registra a lista, mas o bloqueio por IP é aplicado no firewall/servidor quando o sistema é hospedado por conta própria (ver README). Tentativas de login de qualquer origem ficam registradas na auditoria.</p>
        <form id="form-ips"><label>IPs permitidos (um por linha) <textarea name="ips" rows="4">${esc(ips.join('\n'))}</textarea></label>
        <button class="btn primary" type="submit">Salvar IPs</button></form><p id="ips-msg"></p></div>` : `<div class="panel"><p class="muted">O cadastro de IPs permitidos é feito somente pelo dono do sistema.</p></div>`}`;
    const f = $('#form-ips');
    if (f) f.addEventListener('submit', async (e) => {
      e.preventDefault();
      const list = new FormData(e.target).get('ips').split('\n').map((s) => s.trim()).filter(Boolean);
      try { await api('/api/settings/ips', { method: 'PUT', body: JSON.stringify({ allowedIps: list }) }); $('#ips-msg').textContent = 'IPs salvos.'; }
      catch (err) { $('#ips-msg').textContent = err.message; }
    });
  },
};

// ------------------------- Formulários (modal) -------------------------
function clientRow(c) {
  return `<tr><td>${esc(c.name)}</td><td>${esc(c.document || '-')}</td><td>${esc(c.phone || '-')}</td><td>${esc(c.plan || '-')}</td><td>${BRL(c.monthly_value)}</td>
  <td><span class="badge ${c.status === 'Ativo' ? 'green' : 'gray'}">${esc(c.status)}</span></td>
  <td><button class="btn small" onclick="clientForm(${c.id})">Editar</button> <button class="btn small" onclick="clientDetails(${c.id})">Mensalidades</button> <button class="btn small danger" onclick="delClient(${c.id})">Excluir</button></td></tr>`;
}

window.clientForm = async (id) => {
  const c = id ? (window._clients || []).find((x) => x.id === id) : null;
  openModal(id ? 'Editar cliente' : 'Novo cliente', `<form id="m-form">
    ${field('Nome', 'name', c?.name || '', 'text', 'required')}
    ${field('CPF/CNPJ', 'document', c?.document || '')}
    ${field('Telefone', 'phone', c?.phone || '')}
    ${field('E-mail', 'email', c?.email || '', 'email')}
    ${field('Endereço', 'address', c?.address || '')}
    ${field('Plano', 'plan', c?.plan || '', 'text')}
    ${field('Valor mensal (R$)', 'monthly_value', c?.monthly_value ?? '', 'number', 'step="0.01" min="0"')}
    ${selectField('Situação', 'status', ['Ativo', 'Inativo', 'Suspenso'], c?.status || 'Ativo')}
    <p class="muted">Com plano e valor, o sistema gera 12 mensalidades automaticamente. Trocar o plano atualiza só as mensalidades futuras não pagas.</p></form>`,
  async () => {
    const d = formData('#m-form');
    d.monthly_value = Number(d.monthly_value) || 0;
    try { id ? await api(`/api/clients/${id}`, { method: 'PUT', body: JSON.stringify(d) }) : await api('/api/clients', { method: 'POST', body: JSON.stringify(d) }); closeModal(); go('clients'); }
    catch (e) { alert(e.message); }
  });
};

window.clientDetails = async (id) => {
  const c = await api(`/api/clients/${id}`);
  openModal(`Mensalidades — ${c.name}`, c.installments?.length
    ? `<table><tr><th>Parcela</th><th>Vencimento</th><th>Valor</th><th>Status</th></tr>${c.installments.map((i) => `<tr><td>${i.installment_number}/12</td><td>${esc(i.due_date)}</td><td>${BRL(i.amount)}</td><td>${i.status === 'pago' ? 'Pago' : 'Pendente'}</td></tr>`).join('')}</table>`
    : '<p class="muted">Sem mensalidades geradas (cliente sem plano ou sem valor mensal).</p>', () => closeModal());
  $('#modal-confirm').textContent = 'Fechar';
};

window.delClient = async (id) => { if (confirm('Excluir este cliente?')) { await api(`/api/clients/${id}`, { method: 'DELETE' }); go('clients'); } };

window.ticketForm = async (id) => {
  const t = id ? (window._tickets || []).find((x) => x.id === id) : null;
  const clients = window._clients || await api('/api/clients');
  openModal(id ? 'Editar chamado' : 'Novo chamado', `<form id="m-form">
    ${selectField('Cliente', 'client_id', [''].concat(clients.map((c) => `${c.id} - ${c.name}`)), t ? `${t.client_id} - ${(clients.find((c) => c.id === t.client_id) || {}).name || ''}` : '')}
    ${field('Título', 'title', t?.title || '', 'text', 'required')}
    <label>Descrição <textarea name="description">${esc(t?.description || '')}</textarea></label>
    ${selectField('Prioridade', 'priority', ['Baixa', 'Média', 'Alta', 'Urgente'], t?.priority || 'Média')}
    ${field('Responsável', 'assignee', t?.assignee || '')}
    ${t ? selectField('Status', 'status', ['Aberto', 'Em atendimento', 'Resolvido', 'Fechado'], t.status) : ''}</form>`,
  async () => {
    const d = formData('#m-form');
    d.client_id = d.client_id ? Number(String(d.client_id).split(' - ')[0]) : null;
    try { id ? await api(`/api/tickets/${id}`, { method: 'PUT', body: JSON.stringify(d) }) : await api('/api/tickets', { method: 'POST', body: JSON.stringify(d) }); closeModal(); go('tickets'); }
    catch (e) { alert(e.message); }
  });
};
window.delTicket = async (id) => { if (confirm('Excluir este chamado?')) { await api(`/api/tickets/${id}`, { method: 'DELETE' }); go('tickets'); } };

window.financeForm = async () => {
  openModal('Novo lançamento', `<form id="m-form">
    ${selectField('Tipo', 'type', ['receita', 'despesa'])}
    ${field('Descrição', 'description', '', 'text', 'required')}
    ${field('Categoria', 'category', '', 'text')}
    ${field('Valor (R$)', 'amount', '', 'number', 'step="0.01" min="0" required')}
    ${field('Vencimento', 'due_date', new Date().toISOString().slice(0, 10), 'date')}</form>`,
  async () => {
    const d = formData('#m-form'); d.amount = Number(d.amount);
    try { await api('/api/finance', { method: 'POST', body: JSON.stringify(d) }); closeModal(); go('finance'); } catch (e) { alert(e.message); }
  });
};
window.payFinance = async (id) => { await api(`/api/finance/${id}/pay`, { method: 'PUT', body: '{}' }); go('finance'); };
window.delFinance = async (id) => { if (confirm('Excluir este lançamento?')) { await api(`/api/finance/${id}`, { method: 'DELETE' }); go('finance'); } };

window.fieldForm = async (id) => {
  const o = id ? (window._field || []).find((x) => x.id === id) : null;
  const clients = window._clients || await api('/api/clients').catch(() => []);
  const isTech = state.user.role === 'Técnico';
  openModal(id ? 'Editar ordem' : 'Nova ordem de serviço', `<form id="m-form">
    ${isTech ? '' : selectField('Cliente', 'client_id', [''].concat(clients.map((c) => `${c.id} - ${c.name}`)), o ? `${o.client_id} - ${(clients.find((c) => c.id === o.client_id) || {}).name || ''}` : '')}
    ${field('Título', 'title', o?.title || '', 'text', 'required')}
    ${isTech ? '' : field('Técnico (usuário)', 'technician', o?.technician || '', 'text', 'required')}
    ${field('Endereço', 'address', o?.address || '')}
    ${field('Data', 'scheduled_date', o?.scheduled_date || new Date().toISOString().slice(0, 10), 'date')}
    ${field('Hora', 'scheduled_time', o?.scheduled_time || '', 'time')}
    ${selectField('Status', 'status', ['Agendada', 'Deslocamento', 'Execução', 'Concluída', 'Cancelada'], o?.status || 'Agendada')}
    <label>Observações <textarea name="notes">${esc(o?.notes || '')}</textarea></label></form>`,
  async () => {
    const d = formData('#m-form');
    if (d.client_id) d.client_id = Number(String(d.client_id).split(' - ')[0]);
    try { id ? await api(`/api/field/${id}`, { method: 'PUT', body: JSON.stringify(d) }) : await api('/api/field', { method: 'POST', body: JSON.stringify(d) }); closeModal(); go('field'); }
    catch (e) { alert(e.message); }
  });
};
window.delField = async (id) => { if (confirm('Excluir esta ordem?')) { await api(`/api/field/${id}`, { method: 'DELETE' }); go('field'); } };

window.userForm = async (id) => {
  const u = id ? (window._users || []).find((x) => x.id === id) : null;
  openModal(id ? 'Editar usuário' : 'Novo usuário', `<form id="m-form">
    ${field('Usuário', 'username', u?.username || '', 'text', u ? 'disabled' : 'required')}
    ${field(u ? 'Nova senha (deixe vazio para manter)' : 'Senha (mín. 6 caracteres)', 'password', '', 'password', u ? '' : 'required minlength="6"')}
    ${selectField('Perfil', 'role', ['Administrador', 'TI', 'Atendente', 'Técnico'], u?.role || 'Atendente')}
    ${totpField()}</form>`,
  async () => {
    const d = formData('#m-form');
    if (u && !d.password) delete d.password;
    try {
      id ? await api(`/api/users/${id}`, { method: 'PUT', body: JSON.stringify(d) })
         : await api('/api/users', { method: 'POST', body: JSON.stringify(d) });
      closeModal(); go('users');
    } catch (e) { alert(e.message); }
  });
};
window.delUser = async (id, username) => {
  openModal('Excluir usuário', `<p>Excluir <strong>${esc(username)}</strong>? Esta ação exige seu código 2FA.</p><form id="m-form">${totpField()}</form>`,
    async () => {
      try { await api(`/api/users/${id}`, { method: 'DELETE', body: JSON.stringify(formData('#m-form')) }); closeModal(); go('users'); }
      catch (e) { alert(e.message); }
    });
};
window.unlockUser = async (id, username) => {
  openModal('Desbloquear conta', `<p>Desbloquear <strong>${esc(username)}</strong>? Confirme com sua senha e seu código 2FA.</p><form id="m-form">
    ${field('Sua senha', 'password', '', 'password', 'required')}${totpField()}</form>`,
  async () => {
    try { await api(`/api/users/${id}/unlock`, { method: 'POST', body: JSON.stringify(formData('#m-form')) }); closeModal(); go('users'); }
    catch (e) { alert(e.message); }
  });
};
window.setup2faFromApp = async () => { await loadTotpSetup(); show('#screen-totp'); };

boot();
