# Configuração de clientes

Cada pessoa e cada cliente de IA recebe um bearer token próprio. Não reutilize um token entre
usuários, ChatGPT, Codex, Claude Desktop ou automações.

## Cliente MCP HTTP

- URL: `https://mcp-reseller.semeiontech.com/mcp`
- Transporte: Streamable HTTP
- Header: `Authorization: Bearer SEU_TOKEN`

## Codex

Guarde o token em uma variável de ambiente e registre o endpoint:

```bash
export CPANEL_RESELLER_MCP_TOKEN='rmcp_...'
codex mcp add cpanel-reseller \
  --url https://mcp-reseller.semeiontech.com/mcp \
  --bearer-token-env-var CPANEL_RESELLER_MCP_TOKEN
```

Na estação administrativa deste projeto, o token fica no Keychain do macOS e o Codex usa o
wrapper local protegido; nenhum segredo é inserido em `config.toml`.

## Clientes somente stdio

Instale o pacote Python do projeto e configure:

```json
{
  "mcpServers": {
    "cpanel-reseller": {
      "command": "reseller-mcp-bridge",
      "env": {
        "RESELLER_MCP_URL": "https://mcp-reseller.semeiontech.com/mcp",
        "RESELLER_MCP_ACCESS_TOKEN": "rmcp_..."
      }
    }
  }
}
```

Em ambientes de equipe, substitua o valor literal por um secret manager ou variável injetada pelo
runtime. O bridge usa `mcp-remote` e mantém o bearer fora dos argumentos do processo.

## Envio de imagens (`reseller-mcp-upload`)

Imagens nunca vão em argumentos de ferramenta. O binário segue por HTTP para o staging do servidor
e o MCP só recebe os `staging_id`:

1. `~/.local/share/integer-reseller-mcp/upload.sh <arquivos ou pasta>` lê o bearer do Keychain
   (mesmo item do `run.sh`) e chama `reseller-mcp-upload`, que envia um multipart para
   `POST /staging/images`. Exige papel `operator`; a saída é JSON com `items` (cada um com
   `staging_id`, `name`, `format`, `size`, `sha256`) e `rejected`.
2. `action_prepare` de `workflow.images_publish` com `dir` (dentro de `public_html`, já existente)
   e `items: [{"staging_id": "...", "name": "opcional.png"}]`, e depois `action_execute`.

Limites: PNG, JPEG, WebP, GIF ou AVIF; 10 MB por arquivo, 40 MB e 20 arquivos por lote; o staging
expira em 1 hora e só é visível para quem enviou. Nunca há sobrescrita: um nome que já existe é
recusado com `DESTINATION_EXISTS` (troque a imagem com um nome novo, por exemplo `-02`).

Exemplo (peças de e-mail do m-dias):

```sh
~/.local/share/integer-reseller-mcp/upload.sh ~/Projetos/m-dias/mail-marketing/emails/static
# action_prepare workflow.images_publish, conta promocaosaborque,
#   {"dir": "public_html/mail-campanha/images", "items": [{"staging_id": "..."}]}
```

O `upload.sh` é igual ao `run.sh`, trocando a última linha por
`exec <projeto>/.venv/bin/reseller-mcp-upload "$@"`.

## Emissão e revogação

No servidor de produção (SSH só pelo Tailscale), rode o `reseller-mcp-admin` com `docker exec`
direto no container. O `docker compose` não serve para isso: o Compose de produção fica no
repositório de infraestrutura, e o `.env` só pode ser lido pela conta de serviço. Sem acesso direto
ao Docker, use `sudo`.

```bash
sudo docker exec cpanel-reseller-mcp-reseller-mcp-1 reseller-mcp-admin users create USUARIO \
  --role operator --scope acctalpha
sudo docker exec cpanel-reseller-mcp-reseller-mcp-1 reseller-mcp-admin tokens issue USUARIO CLIENTE
sudo docker exec cpanel-reseller-mcp-reseller-mcp-1 reseller-mcp-admin tokens list
sudo docker exec cpanel-reseller-mcp-reseller-mcp-1 reseller-mcp-admin tokens revoke KEY_ID
```

Tokens expiram em 90 dias por padrão (`--expires-days`, até 365). Um token expirado gera
`401 invalid_token`. No cliente via `mcp-remote`, o sintoma engana: o bridge tenta registrar OAuth,
recebe 404 e encerra, e o Claude Code mostra só `CONNECTION_CLOSED`. Confira `expires_at` com
`tokens list`, emita um token novo e troque o valor no secret store do cliente (na estação
administrativa, o item do Keychain usado pelo wrapper).

Use `viewer` para consultas, `operator` para operações reversíveis e `admin` para o catálogo
avançado e ações destrutivas. Escopos aceitam uma ou mais contas cPanel; `*` é acesso global ao
reseller e deve ficar restrito a administradores.

## Configuração do upstream cPanel/WHM (servidor)

`RESELLER_MCP_CPANEL_RESELLER` no `.env` do servidor **precisa ser o usuário reseller real da
WHM** — o valor `demo-reseller` do `.env.example` é só placeholder e resulta em `Access denied`
mesmo com token válido. O mesmo vale para `RESELLER_MCP_CPANEL_BASE_URL`, que aponta para o
endpoint WHM do servidor (`https://<seu-servidor>:2087`).

A conexão ao WHM usa três tokens próprios (`RESELLER_MCP_CPANEL_READER_TOKEN`,
`_OPERATOR_TOKEN`, `_ADMIN_TOKEN`), com ACLs crescentes:

- **reader:** `acct-summary`, `basic-system-info`, `basic-whm-functions`, `cpanel-api`,
  `list-accts`, `list-pkgs`, `mailcheck`, `mysql-info`, `show-bandwidth`, `ssl-info`.
- **operator:** ACLs do reader + `create-acct`, `create-dns`, `create-user-session`, `edit-dns`,
  `edit-mx`, `manage-dns-records`, `ssl`, `suspend-acct`. `create-user-session` permite o upload
  de imagens (`workflow.images_publish`): o proxy `uapi_cpanel` da WHM descarta corpo multipart,
  então o envio passa por uma sessão de cPanel.
- **admin:** herda operator, sem restrição adicional de ACL.

Autenticação direta na WHM API usa o header `Authorization: whm <reseller>:<TOKEN>`. Ao criar um
token novo via `api_token_create`, capturar e persistir o segredo imediatamente — a WHM não deixa
recuperar depois. `.env` é gitignored e deve ficar com `chmod 600`; os valores dos três tokens
nunca devem ir para memória de IA, logs ou conversa — só os nomes/labels, se precisar rastrear
qual token é qual para revogação.
