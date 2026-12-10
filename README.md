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

Exemplo de `.env` (não versionar): crie um arquivo `.env` com `SESSION_SECRET=uma-senha-longa-e-secreta`.

## Primeiro acesso

1. Na primeira abertura, o sistema mostra a **tela de configuração inicial**.
2. Crie a conta do **dono do sistema** (Administrador principal) com usuário e senha próprios.
3. **Não existe senha padrão e não existe cadastro público** — só o dono (e o TI, depois) cria contas de funcionários.
4. Ative a **verificação em duas etapas (2FA)** no primeiro login: escaneie o QR Code no Google Authenticator ou Microsoft Authenticator.

## Modelo de segurança

| Perfil | Acesso |
| --- | --- |
| **Administrador (dono)** | Acesso total. Único que desbloqueia contas e cadastra IPs permitidos. |
| **TI** | Acesso total (clientes, chamados, financeiro, campo, equipe, auditoria). |
| **Atendente** | Clientes e chamados. Não vê financeiro, campo, equipe nem auditoria. |
| **Técnico** | Apenas as **próprias** ordens de serviço de campo. |

- **Login com senha** — senhas guardadas com hash bcrypt.
- **Verificação em duas etapas (TOTP)** — obrigatória para Administrador e TI no login, e exigida novamente para **ações sensíveis**: criar/excluir usuários e mudar perfil de acesso. O segredo do 2FA é configurado somente pelo dono.
- **Bloqueio permanente** — após **5 senhas erradas**, a conta é bloqueada e **somente o dono** consegue desbloquear (confirmando com a própria senha + código 2FA). A conta do dono é isenta do bloqueio automático: ele é a única pessoa que pode desbloquear os outros — se a conta dele travasse, o sistema ficaria sem saída. A conta do dono continua protegida por senha e 2FA.
- **Sem auto-registro** — ninguém de fora consegue criar conta sozinha.
- **Sessões** — sessão no servidor, expira após 8h, com logout.
- **Auditoria** — logins (inclusive tentativas falhas), criações, alterações, baixas e desbloqueios ficam registrados com data, usuário e IP de origem.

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
