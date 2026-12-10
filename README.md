# Sistema de Gestão

Sistema de gestão para empresas de **telecomunicações** (provedores de internet, suporte técnico) que também serve para **outros ramos de serviços**. Interface em português (pt-BR), sem passo de build: é só instalar e rodar.

## O que o sistema faz

- **Painel** — clientes ativos, chamados abertos, visitas de campo de hoje, contas vencidas e receita do mês.
- **Clientes** — cadastro completo (nome, CPF/CNPJ, telefone, e-mail, endereço, plano, valor mensal, situação), busca e filtro. Ao cadastrar um cliente **com plano e valor mensal, o sistema gera automaticamente 12 mensalidades** (uma por mês, prazo de 12 meses). Se o plano mudar, só as mensalidades futuras **não pagas** assumem o novo valor; as já pagas ficam intactas.
- **Chamados** — abertura vinculada ao cliente, prioridade (Baixa/Média/Alta/Urgente), responsável e fluxo de status: Aberto → Em atendimento → Resolvido → Fechado.
- **Financeiro** — receitas e despesas com vencimento, categoria, baixa de pagamento e totais (a receber, a pagar, pago).
- **Campo** — ordens de serviço com técnico, data/hora, endereço e fluxo: Agendada → Deslocamento → Execução → Concluída.
- **Equipe** — gestão de usuários do sistema (ver Segurança).
- **Auditoria** — registro de quem entrou, quando, de qual IP, e o que cada usuário fez.

## Como instalar e rodar

Pré-requisito: **Node.js 22 ou superior** (o SQLite usado é o `node:sqlite`, nativo do Node — não precisa compilar nada).

```bash
npm install
npm start
```

Abra **http://localhost:3000** no navegador.

Para desenvolvimento (reinicia sozinho ao alterar o código):

```bash
npm run dev
```

O banco de dados é um arquivo SQLite local (`sistema.db`, criado na primeira execução). Ele **começa vazio** e **não vai para o Git** (está no `.gitignore`).

### Variáveis de ambiente (opcionais)

| Variável | Padrão | Descrição |
| --- | --- | --- |
| `PORT` | `3000` | Porta do servidor |
| `SESSION_SECRET` | gerado a cada início | Segredo das sessões — **defina um valor fixo e secreto em produção** |
| `DB_PATH` | `./sistema.db` | Caminho do arquivo do banco |
| `LOCKOUT_BASE_SECONDS` | `60` | Base do bloqueio temporário do dono (60s → 5min → 15min → 60min) |
| `LOGIN_RATE_BLOCK_SECONDS` | `60` | Base do bloqueio por IP após 10 falhas de login |

Exemplo de `.env` (não versionar): crie um arquivo `.env` com `SESSION_SECRET=uma-senha-longa-e-secreta`.

## Primeiro acesso

1. Na primeira abertura, o sistema mostra a **tela de configuração inicial**.
2. Crie a conta do **dono do sistema** (Administrador principal) com usuário e senha próprios.
3. **Não existe senha padrão e não existe cadastro público** — só o dono (e o TI, depois) cria contas de funcionários.
4. **Ative a verificação em duas etapas (2FA) antes de entrar**: escaneie o QR Code no Google Authenticator ou Microsoft Authenticator e confirme o código. O acesso só é liberado depois disso — Administrador e TI **não entram sem 2FA ativo**.

## Modelo de segurança

| Perfil | Acesso |
| --- | --- |
| **Administrador (dono)** | Acesso total. Único que desbloqueia contas e cadastra IPs permitidos. |
| **TI** | Acesso total (clientes, chamados, financeiro, campo, equipe, auditoria). |
| **Atendente** | Clientes e chamados. Não vê financeiro, campo, equipe nem auditoria. |
| **Técnico** | Apenas as **próprias** ordens de serviço de campo. |

- **Login com senha** — senhas guardadas com hash bcrypt.
- **Verificação em duas etapas (TOTP) obrigatória** — Administrador e TI **não entram sem 2FA ativo**: o servidor recusa a sessão completa e qualquer ação sensível enquanto o 2FA não estiver ativado. O 2FA também é exigido novamente para **ações sensíveis**: criar/excluir usuários, mudar perfil de acesso, desbloquear contas e alterar a lista de IPs. Não existe caminho para desativar o 2FA de Administrador/TI.
- **Bloqueio de conta** — após **5 senhas erradas**, a conta é bloqueada permanentemente e **somente o dono** consegue desbloquear (confirmando com a própria senha + código 2FA). A conta do dono tem **bloqueio temporário escalonado** (1min → 5min → 15min → 60min) em vez de permanente — assim ela nunca fica travada sem saída, mas tentativas repetidas contra ela são inviáveis. Cada falha fica registrada na auditoria.
- **Rate limiting por IP** — após 10 falhas de login a partir do mesmo IP, o IP é bloqueado temporariamente com bloqueio progressivo. (Em memória, por instância; para várias instâncias, use um armazenamento compartilhado como Redis.)
- **Sessões persistentes e seguras** — sessões guardadas no SQLite (não no MemoryStore), cookie HttpOnly + SameSite=Lax + Secure automático em HTTPS, e o id de sessão é **regenerado após o login e após confirmar o 2FA**. Sessão expira após 8h, com logout.
- **Dinheiro em centavos inteiros** — valores monetários são validados no servidor (sem negativos, sem zero onde não faz sentido, no máximo 2 casas decimais) e guardados em centavos; operações em lote (geração de mensalidades, baixa, troca de plano) usam transações SQL atômicas.
- **Permissões por campo** — cada rota aceita só os campos que aquele perfil pode alterar. Técnico só muda **status e observações das próprias ordens**; Atendente não altera plano nem valor mensal; exclusão de cliente com chamados, lançamentos ou ordens vinculados é bloqueada (use Inativo/Suspenso).
- **Proteção CSRF** — toda mutação da API exige o token CSRF (double-submit cookie) mais validação de Origin/Referer.
- **Sem auto-registro** — ninguém de fora consegue criar conta sozinha.
- **Auditoria** — logins (inclusive tentativas falhas), criações, alterações, baixas e desbloqueios ficam registrados com data, usuário e IP de origem.

### Correções de segurança — Fase 1 (2026-12-10)

Revisão externa encontrou 6 problemas (nota 5,5/10) e todos foram corrigidos aqui:

1. **2FA contornável** — ações sensíveis eram permitidas sem 2FA ativo; agora é obrigatório no servidor.
2. **Sessões em MemoryStore** — agora persistentes em SQLite, com cookie seguro e regeneração.
3. **Sem rate limiting / dono isento de bloqueio** — agora há limite por IP e bloqueio temporário escalonado do dono.
4. **Valores financeiros sem validação** — agora validação server-side, centavos inteiros e transações atômicas.
5. **Permissões por campo incompletas** — agora whitelist explícita por rota/perfil.
6. **Sem proteção CSRF** — agora double-submit cookie + validação de origem.

**Correção extra (pós-revisão):** a revisão encontrou um possível XSS — nomes de clientes eram inseridos sem escape nas `<option>` dos formulários de chamado e ordem de campo. Corrigido: `selectField` agora escapa rótulo, nome e texto das opções, e o servidor envia headers `X-Content-Type-Options`, `X-Frame-Options` e `Referrer-Policy`. Teste de regressão em `tests/xss.test.js` (14 testes no total).

### Testes

```bash
npm test
```

Os testes (Node `node:test`, sem dependências novas) sobem o servidor real com banco temporário e cobrem: 2FA obrigatório, ações sensíveis, bloqueio e desbloqueio, bloqueio temporário do dono, rate limiting por IP, validação financeira e centavos, permissões do técnico, CSRF, regeneração de sessão, persistência de sessão após reinício e preservação de histórico na exclusão de cliente.

## Restrição por IP — leia com atenção

O sistema tem uma tela (Segurança, só o dono) para **cadastrar os IPs permitidos da empresa**, e o IP de origem de cada tentativa de login fica registrado na auditoria.

**Mas o bloqueio por IP não é aplicado por este aplicativo**: um aplicativo Node.js atrás de proxies e plataformas de hospedagem nem sempre recebe o IP real de quem acessa, e uma checagem só na tela seria burlável (as APIs podem ser chamadas diretamente). **Não fingimos uma barreira que não existe.**

Para aplicar a restrição de verdade ao hospedar por conta própria, faça no nível do servidor/firewall, por exemplo:

- **Firewall do servidor (ex.: UFW/iptables)** — liberar a porta do sistema somente para os IPs da empresa.
- **Proxy reverso (ex.: Nginx)** — `allow <IP da empresa>; deny all;` na localização do sistema.
- **Cloudflare Zero Trust / Access** — regra de acesso por IP antes de chegar ao servidor.
- **VPN da empresa** — só dispositivos conectados à VPN alcançam o sistema (efeito equivalente ao bloqueio por IP).

A lista cadastrada no sistema serve como a fonte oficial dos IPs autorizados para configurar qualquer uma dessas camadas.

## Estrutura do projeto

```
sistema-de-gestao-github/
├── server.js          # Backend Express + SQLite (toda a API)
├── public/
│   ├── index.html     # Telas (setup, login, 2FA, app)
│   ├── app.js         # Frontend (SPA em JS puro)
│   └── styles.css     # Estilos
├── package.json
├── .gitignore
└── README.md
```

## Licença

MIT — use, adapte e venda como quiser. Recomenda-se revisar as obrigações da LGPD ao tratar dados de clientes (CPF/CNPJ, endereço, telefone).
