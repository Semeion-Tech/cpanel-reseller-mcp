# CI/CD com GitHub Actions

## Pipeline

O workflow [`.github/workflows/ci-cd.yml`](../.github/workflows/ci-cd.yml) possui quatro gates:

1. `Quality, tests and security`: Python 3.12, dependências congeladas, Ruff, Mypy estrito,
   Pytest, Actionlint, ShellCheck, `pip-audit` e Trivy para vulnerabilidades, segredos e
   configuração insegura.
2. `Container build`: build AMD64 sem permissões de escrita para validar o container em todos os
   eventos, inclusive pull requests públicos.
3. `Publish signed container`: job privilegiado que existe somente para push em `main` e publica a
   imagem multi-arquitetura AMD64/ARM64 no GHCR. A tag de deploy é imutável (`sha-<commit>`);
   `main` é apenas uma conveniência. A imagem usa o mesmo `uv.lock` congelado auditado no gate
   anterior, a imagem-base Python está fixada por digest e o artefato inclui SBOM, proveniência e
   uma atestação assinada pelo GitHub.
4. `Deploy production`: registra a aprovação do ambiente GitHub `production`. O servidor busca a versão
   aprovada e faz backup online do SQLite, pull da imagem, health check e rollback.

Pull requests, pushes em `main`, execução manual e a varredura semanal de segunda-feira acionam
CI. Somente `push` em `main` pode publicar imagem e implantar produção. Execuções concorrentes de
produção nunca cancelam umas às outras.

As Actions externas estão fixadas por SHA completo. O Dependabot monitora `uv`, Docker e as
próprias GitHub Actions semanalmente.

## Configuração obrigatória no GitHub

Crie o environment `production` em **Settings → Environments**:

- limite o deployment à branch `main`;
- não armazene tokens cPanel, `.env` ou o banco no GitHub.

No plano GitHub Free, o repositório público permite required reviewers, wait timer e restrição do
environment à branch protegida. O repositório não guarda secrets de
deploy. A credencial que lê a imagem fica só no servidor.

Configure proteção de `main` exigindo pull request e os checks:

- `Quality, tests and security`;
- `Container build`.

Em **Settings → Actions → General**, mantenha o `GITHUB_TOKEN` com permissões mínimas. O workflow
eleva `packages: write` somente no job que publica no GHCR. O job de deploy não recebe permissão.

## Como a versão chega à VPS

A VPS não tem runner deste repositório, e nenhum job roda nela. O job `Deploy production` usa uma
máquina do GitHub e só registra a aprovação do ambiente `production`.

A cada 2 minutos, o servidor consulta a última execução concluída na `main`. Antes de trocar a versão,
confere quem aprovou, se o commit está na `main` e se a imagem foi construída por este workflow. O
resultado do deploy chega por WhatsApp e não aparece no GitHub.

Para repetir um deploy que falhou, refaça o job `Deploy production` e aprove de novo.

## Produção e dados persistentes

O Compose de produção e o comando de deploy ficam no repositório de infraestrutura da Semeion. Mudar o
`compose.yaml` deste repositório não altera a produção. Permanecem intocados:

- `.env` com modo `600`;
- volume `reseller_mcp_data` e sua auditoria SQLite;
- catálogo montado em `data/`;
- tokens em `secrets/`.

Antes de trocar o container, o comando cria um backup SQLite consistente em `/app/data/pre-deploy.db` e
guarda a versão anterior.

## Rollback

Falha de inicialização ou de health check restaura automaticamente a imagem anterior. Os logs da
aplicação ficam só no servidor, porque o log deste workflow é público.

O comando recusa commits anteriores ao que está em produção. Para voltar uma versão, faça `git revert`
na `main`. A volta manual de emergência é feita pelo root, conforme o repositório de infraestrutura.

O backup SQLite não é restaurado automaticamente: as migrações do serviço são aditivas e restaurar
o banco poderia apagar auditoria produzida depois do deploy. Use `pre-deploy.db` apenas após análise
explícita do incidente.

## Crons operacionais

A seguinte tarefa roda a cada 5 minutos no crontab do root do servidor de produção. A fonte desse
crontab fica no repositório de infraestrutura:

```cron
*/5 * * * * cd /opt/cpanel-reseller-mcp && docker compose exec -T reseller-mcp reseller-mcp-admin reap-mysql-grants >> /opt/cpanel-reseller-mcp/.deploy/reap.log 2>&1
```

O cron usa o Compose antigo de `/opt/cpanel-reseller-mcp`, que continua no servidor para operações
manuais. Se ele sair de lá, o cron precisa mudar junto.

Essa tarefa revoga usuários MySQL efêmeros e entradas de host cuja TTL expirou, limpando grants
órfãos que não foram imediatamente revogados durante o encerramento de sessão (rede instável ou
falha de serviço cPanel). É um mecanismo de segurança que evita manter credenciais temporárias ativas
além do esperado.

## Primeira ativação

Antes do primeiro merge em `main`:

1. confirme que a busca automática está ativa no servidor;
2. confirme que Actions pode publicar packages no GHCR;
3. proteja `main` com os checks obrigatórios quando o plano do GitHub permitir;
4. execute o primeiro workflow manualmente para validar CI, sem deploy;
5. faça o primeiro push em `main` acompanhado e confirme o rollback tag na VPS.
