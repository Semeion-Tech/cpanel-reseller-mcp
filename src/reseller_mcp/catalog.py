from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .models import ApiFamily, Capability, Risk, Role

BLOCKED_FUNCTIONS = {
    "accesshash",
    "api_token_create",
    "api_token_get_details",
    "api_token_list",
    "api_token_revoke",
    "api_token_update",
    "create_user_session",
    "execute_remote_whmapi1_with_password",
    "cors_proxy_get",
    "batch",
    "cpanel",
    "uapi_cpanel",
    "fetch_dkim_private_keys",
    "list_keys",
    # Return private key material (SSL, GPG, DNSSEC and WHM SSL lookups).
    "show_key",
    "fetch_key_and_cabundle_for_certificate",
    "fetch_vhost_ssl_components",
    "fetchsslinfo",
    "export_secret_key",
    "export_zone_key",
    "generate_key",
    "generatessl",
    # Take a private key as an argument; no capability may accept one.
    "upload_key",
    "install_ssl",
    "installssl",
}

EXPLICIT_RISKS: dict[str, tuple[Risk, Role, str]] = {
    "uapi.Backup.fullbackup_to_ftp": (Risk.EXTERNAL_SIDE_EFFECT, Role.ADMIN, "admin"),
    "uapi.Backup.fullbackup_to_homedir": (
        Risk.EXTERNAL_SIDE_EFFECT,
        Role.OPERATOR,
        "operator",
    ),
    "uapi.Market.request_ssl_certificates": (
        Risk.EXTERNAL_SIDE_EFFECT,
        Role.OPERATOR,
        "operator",
    ),
    "uapi.SiteQuality.send_activation_email": (
        Risk.EXTERNAL_SIDE_EFFECT,
        Role.OPERATOR,
        "operator",
    ),
    "uapi.Email.unset_manual_mx_redirects": (
        Risk.REVERSIBLE_WRITE,
        Role.OPERATOR,
        "operator",
    ),
    "uapi.ContactInformation.unset_email_addresses": (
        Risk.REVERSIBLE_WRITE,
        Role.OPERATOR,
        "operator",
    ),
    "uapi.Fileman.get_file_content": (Risk.SENSITIVE_READ, Role.ADMIN, "reader"),
    "database.query_readonly": (Risk.SENSITIVE_READ, Role.OPERATOR, "operator"),
    "database.transaction_execute": (Risk.DESTRUCTIVE, Role.OPERATOR, "operator"),
    "workflow.database_migration_apply": (Risk.DESTRUCTIVE, Role.ADMIN, "admin"),
    "workflow.git_clone": (Risk.EXTERNAL_SIDE_EFFECT, Role.OPERATOR, "operator"),
    "workflow.images_publish": (Risk.REVERSIBLE_WRITE, Role.OPERATOR, "operator"),
}

DESTRUCTIVE = re.compile(
    r"(^|_)(delete|remove|kill|terminate|destroy|drop|erase|unlink|revoke|restore|reset"
    r"|cancel|expunge|empty|clear)(_|$)"
    r"|remove_ip|deldb|deluser|delete_zone|killdns|removeacct|terminateacct",
    re.IGNORECASE,
)
WRITE = re.compile(
    r"(^|_)(add|create|set|unset|update|edit|change|enable|disable|ensure|install|upload|save|suspend|unsuspend|start|stop|generate|provision|assign|unassign|hold|release|rebuild|toggle|rename|import|activate|deactivate|park|unpark"
    r"|process|enqueue|swap|configure|recreate|rescan|reorder|store|blacklist|whitelist|ignore"
    r"|convert|resize|repair|register|unregister|publish|reinstate|dismiss|merge|nvset)(_|$)"
    r"|addpop|passwd|mkdir|save_file_content|suspendacct|unsuspendacct|createacct",
    re.IGNORECASE,
)
# Upstream WHM/UAPI names often glue the verb to its object (addsubdomain, killpkg,
# resetzone, savemxs). The boundary-based patterns above miss those, so a verb at the
# start of the function name is also treated as a mutation.
DESTRUCTIVE_PREFIX = re.compile(
    r"^(del(?!iver)|delete|remove|kill|terminate|destroy|drop|erase|unlink|revoke|restore|reset"
    r"|cancel|expunge|empty|clear)",
    re.IGNORECASE,
)
WRITE_PREFIX = re.compile(
    r"^(add|create|set|unset|update|edit|change|enable|disable|ensure|install|upload|save"
    r"|suspend|unsuspend|start|stop|generate|provision|assign|unassign|hold|release|rebuild"
    r"|toggle|rename|import|activate|deactivate|park|unpark"
    r"|process|enqueue|swap|configure|recreate|reorder|store|blacklist|whitelist|ignore"
    r"|convert|resize|repair|register|unregister|publish|reinstate|dismiss|merge|nvset|doimport)",
    re.IGNORECASE,
)
# Functions whose names start with a mutating verb but only read state.
READ_OVERRIDES = frozenset(
    {"installed_host", "installed_hosts", "configured_modules", "poll_publish"}
)
PRIVILEGED = re.compile(
    r"password|passwd|token|ssh|shell|privilege|acl|session|sudo|root|remote_whm|accesshash|private.?key|mycnf"
    r"|^uapi\.Batch\.",
    re.IGNORECASE,
)

EXTERNAL_SIDE_EFFECT = re.compile(
    r"send_|request_|fullbackup_to_|deliver_messages|disinfect_files|dispatch_", re.IGNORECASE
)

SENSITIVE_READ = re.compile(
    r"get_file_content|get_message|get_log|audit_log|fetch.*private", re.IGNORECASE
)


ALIASES = {
    "whm.listaccts": "contas usuários hospedagens listar clientes",
    "whm.accountsummary": "conta detalhes domínio plano quota resumo",
    "whm.createacct": "criar provisionar nova conta hospedagem cliente",
    "whm.suspendacct": "suspender bloquear conta",
    "whm.unsuspendacct": "reativar desbloquear conta",
    "whm.removeacct": "excluir apagar encerrar conta",
    "whm.parse_dns_zone": "dns zona registros consultar",
    "whm.mass_edit_dns_zone": "dns editar registros zona",
    "uapi.DNS.lookup": "dns zona registros consultar localizar",
    "uapi.DNS.parse_zone": "dns zona registros interpretar consultar",
    "workflow.dns_cname_ensure": "dns cname alias registro adicionar atualizar microsoft dkim",
    "workflow.dns_txt_ensure": "dns txt spf dmarc texto adicionar atualizar",
    "workflow.dns_record_remove": "dns registro remover excluir apagar",
    "workflow.dns_a_ensure": "dns a ipv4 endereço apontar subdomínio registro adicionar atualizar",
    "workflow.dns_aaaa_ensure": "dns aaaa ipv6 endereço apontar registro adicionar atualizar",
    "workflow.dns_mx_ensure": "dns mx e-mail roteamento servidor prioridade registro adicionar",
    "workflow.dns_srv_ensure": "dns srv serviço porta registro adicionar atualizar",
    "workflow.dns_caa_ensure": "dns caa certificado autoridade letsencrypt registro adicionar",
    "uapi.Email.list_pops": "email emails caixas postais listar",
    "uapi.Email.add_pop": "email criar caixa postal",
    "uapi.Email.delete_pop": "email excluir caixa postal",
    "uapi.Email.suspend_login": "email suspender bloquear login acesso caixa postal desabilitar",
    "uapi.Email.suspend_incoming": "email suspender bloquear recebimento caixa postal desabilitar",
    "uapi.Email.unsuspend_login": "email reativar desbloquear login acesso caixa postal habilitar",
    "uapi.Email.unsuspend_incoming": "email reativar desbloquear recebimento caixa postal",
    "uapi.Mysql.list_databases": "mysql banco bancos listar",
    "uapi.Ftp.list_ftp": "ftp usuários listar",
    "uapi.DomainInfo.list_domains": "domínios subdomínios listar",
    "uapi.Fileman.get_file_content": "arquivo ler conteúdo",
    "uapi.Fileman.save_file_content": "arquivo salvar escrever conteúdo",
    "uapi.Fileman.list_files": "arquivos diretórios inventário listar",
    "api2.Fileman.listfiles": "arquivos diretórios pastas listar api2 home public_html",
    "api2.Fileman.mkdir": "criar diretório pasta mkdir api2 public_html",
    "uapi.VersionControl.retrieve": "git repositório repositórios branch remoto clone listar",
    "workflow.git_clone": "git clonar clone repositório github publicar código deploy",
    "workflow.images_publish": (
        "imagem imagens publicar upload enviar subir arquivo png jpg jpeg webp gif avif "
        "e-mail assets public_html"
    ),
    "uapi.VersionControlDeployment.retrieve": "git deploy implantação estado status cpanel.yml",
    "api2.Fileman.fileop": "apagar excluir remover lixeira mover copiar arquivo diretório trash",
    "uapi.Email.list_mxs": "email mx roteamento servidor",
    "workflow.redirect_ensure": "redirecionamento redirect domínio url apontar 301 302 criar",
    "workflow.redirect_remove": "redirecionamento redirect domínio remover excluir apagar",
    "uapi.SubDomain.addsubdomain": "subdomínio criar adicionar subdomain document root",
    "workflow.subdomain_remove": "subdomínio remover excluir apagar subdomain delete",
    "workflow.trash_empty": "lixeira esvaziar limpar apagar definitivo trash empty purge",
    "uapi.Mime.list_redirects": "redirecionamento redirect htaccess 301 302 domínio url listar",
    "uapi.DomainInfo.domains_data": "domínios document root docroot subdomínios addon hospedagem",
    "uapi.Email.list_forwarders": "email encaminhadores redirecionamentos",
    "uapi.Email.list_auto_responders": "email autoresponders respostas automáticas",
    "uapi.EmailAuth.validate_current_spfs": "spf validar autenticação email dns",
    "uapi.EmailAuth.validate_current_dkims": "dkim validar autenticação email dns",
    "uapi.Ftp.allows_anonymous_ftp": "ftp anônimo segurança verificar",
    "uapi.LangPHP.php_get_vhost_versions": "php versão virtual host document root",
    "uapi.SSL.list_ssl_items": "ssl certificados validade tls https",
    "uapi.SSL.can_ssl_redirect": "ssl https redirecionamento seguro",
    "uapi.SSL.installed_hosts": "ssl certificado instalado sites domínios validade https",
    "uapi.SSL.list_certs": "ssl certificados listar validade emissor expira",
    "uapi.SSL.get_autossl_problems": "autossl problemas falha certificado renovação",
    "uapi.SSL.get_autossl_excluded_domains": "autossl domínios excluídos exceção",
    "uapi.SSL.get_autossl_pending_queue": "autossl fila pendente aguardando",
    "uapi.SSL.is_autossl_check_in_progress": "autossl verificação andamento executando",
    "uapi.WebVhosts.list_ssl_capable_domains": "ssl domínios aptos certificado virtual host",
    "uapi.Bandwidth.query": "banda tráfego consumo conta domínio",
    "database.query_readonly": "banco dados mysql consulta select leitura",
    "database.transaction_execute": "banco dados mysql escrever transacao update delete insert",
    "workflow.database_migration_apply": "banco dados migration migracao versionada aplicar",
}


def classify(operation: str) -> tuple[Risk, Role, str]:
    if operation in EXPLICIT_RISKS:
        return EXPLICIT_RISKS[operation]
    function = operation.rsplit(".", 1)[-1]
    if function in BLOCKED_FUNCTIONS or PRIVILEGED.search(operation):
        return Risk.PRIVILEGED, Role.ADMIN, "admin"
    if function in READ_OVERRIDES:
        return Risk.READ, Role.VIEWER, "reader"
    if DESTRUCTIVE.search(function) or DESTRUCTIVE_PREFIX.search(function):
        return Risk.DESTRUCTIVE, Role.ADMIN, "admin"
    if EXTERNAL_SIDE_EFFECT.search(function):
        return Risk.EXTERNAL_SIDE_EFFECT, Role.OPERATOR, "operator"
    if WRITE.search(function) or WRITE_PREFIX.search(function):
        return Risk.REVERSIBLE_WRITE, Role.OPERATOR, "operator"
    if SENSITIVE_READ.search(function):
        return Risk.SENSITIVE_READ, Role.ADMIN, "reader"
    return Risk.READ, Role.VIEWER, "reader"


def _schema(
    properties: dict[str, dict[str, Any]] | None = None, required: list[str] | None = None
) -> dict[str, Any]:
    return {
        "type": "object",
        "additionalProperties": False,
        "properties": properties or {},
        "required": required or [],
    }


def curated_capabilities() -> list[Capability]:
    string = {"type": "string", "minLength": 1}
    integer = {"type": "integer", "minimum": 0}
    boolean_integer = {"type": "integer", "enum": [0, 1]}
    dns_ttl = {"type": "integer", "minimum": 60, "maximum": 86400}
    dns_common = {
        "zone": string,
        "name": string,
        "ttl": dns_ttl,
        "replace_existing": {"type": "boolean", "default": False},
        "allow_multiple": {"type": "boolean", "default": False},
    }
    port_number = {"type": "integer", "minimum": 0, "maximum": 65535}
    definitions: list[dict[str, Any]] = [
        {
            "id": "whm.version",
            "title": "Versão do cPanel/WHM",
            "description": "Retorna a versão exata do servidor cPanel/WHM.",
            "schema": _schema(),
        },
        {
            "id": "whm.myprivs",
            "title": "Privilégios do reseller",
            "description": "Lista os privilégios efetivos do revendedor autenticado.",
            "schema": _schema(),
        },
        {
            "id": "whm.listaccts",
            "title": "Listar contas",
            "description": "Lista contas cPanel pertencentes ao reseller, com domínio e status.",
            "schema": _schema(
                {"search": string, "searchtype": {"type": "string", "default": "owner"}}
            ),
        },
        {
            "id": "whm.accountsummary",
            "title": "Inspecionar conta",
            "description": "Retorna o resumo de uma conta cPanel específica.",
            "schema": _schema({"user": string}, ["user"]),
        },
        {
            "id": "whm.createacct",
            "title": "Provisionar conta",
            "description": "Cria uma conta cPanel subordinada ao reseller.",
            "schema": _schema(
                {"username": string, "domain": string, "password": string, "pkgname": string},
                ["username", "domain", "password"],
            ),
        },
        {
            "id": "whm.suspendacct",
            "title": "Suspender conta",
            "description": "Suspende uma conta cPanel, preservando seus dados.",
            "schema": _schema({"user": string, "reason": string}, ["user"]),
        },
        {
            "id": "whm.unsuspendacct",
            "title": "Reativar conta",
            "description": "Remove a suspensão de uma conta cPanel.",
            "schema": _schema({"user": string}, ["user"]),
        },
        {
            "id": "whm.removeacct",
            "title": "Encerrar conta",
            "description": "Exclui definitivamente uma conta cPanel e seus dados.",
            "schema": _schema({"user": string, "keepdns": {"type": "boolean"}}, ["user"]),
        },
        {
            "id": "whm.showbw",
            "title": "Consultar banda",
            "description": "Retorna o consumo de largura de banda das contas.",
            "schema": _schema({"search": string}),
        },
        {
            "id": "whm.verify_user_has_feature",
            "title": "Verificar recurso da conta",
            "description": "Confirma se uma conta cPanel possui um recurso específico habilitado.",
            "schema": _schema({"user": string, "feature": string}, ["user", "feature"]),
            "examples": [{"user": "cliente", "feature": "sslmanager"}],
        },
        {
            "id": "uapi.DomainInfo.list_domains",
            "title": "Listar domínios da conta",
            "description": "Lista domínio principal, adicionais, aliases e subdomínios.",
            "schema": _schema(),
        },
        {
            "id": "uapi.Email.list_pops",
            "title": "Listar caixas de e-mail",
            "description": "Lista contas de e-mail da conta cPanel selecionada.",
            "schema": _schema({"domain": string}),
        },
        {
            "id": "uapi.Email.list_mxs",
            "title": "Listar roteamento MX",
            "description": "Lista os servidores MX e o modo de roteamento de e-mail da conta.",
            "schema": _schema({"domain": string}),
        },
        {
            "id": "uapi.DNS.lookup",
            "title": "Consultar registros DNS",
            "description": (
                "Retorna os registros DNS publicados para um domínio pertencente à conta cPanel."
            ),
            "schema": _schema({"domain": string}, ["domain"]),
            "examples": [{"domain": "example.com"}],
        },
        {
            "id": "uapi.DNS.parse_zone",
            "title": "Ler zona DNS estruturada",
            "description": (
                "Retorna a zona DNS parseada de um domínio pertencente à conta cPanel, "
                "incluindo os índices necessários para uma alteração segura."
            ),
            "schema": _schema({"zone": string}, ["zone"]),
            "examples": [{"zone": "example.com"}],
        },
        {
            "id": "uapi.Email.change_mx",
            "title": "Alterar registro MX",
            "description": (
                "Altera um registro MX existente após identificar explicitamente o registro "
                "atual. A operação exige action_prepare e pós-validação por list_mxs."
            ),
            "schema": _schema(
                {
                    "domain": string,
                    "exchanger": string,
                    "oldexchanger": string,
                    "priority": {"type": "integer", "minimum": 0},
                    "oldpriority": {"type": "integer", "minimum": 0},
                    "alwaysaccept": {"type": "integer", "enum": [0, 1]},
                },
                ["domain", "exchanger", "oldexchanger", "priority"],
            ),
            "examples": [
                {
                    "domain": "example.com",
                    "exchanger": "example-com.mail.protection.outlook.com",
                    "oldexchanger": "mail.example.com",
                    "oldpriority": 0,
                    "priority": 0,
                }
            ],
        },
        {
            "id": "uapi.Mime.list_redirects",
            "title": "Listar redirecionamentos",
            "description": (
                "Lista os redirecionamentos configurados nos .htaccess da conta. Pode filtrar "
                "pelo destino exato ou por uma regex aplicada à URL de origem."
            ),
            "schema": _schema({"destination": string, "regex": string}),
            "examples": [{}, {"destination": "https://example.com/"}],
        },
        {
            "id": "uapi.DomainInfo.domains_data",
            "title": "Configuração de hospedagem dos domínios",
            "description": (
                "Retorna, por domínio da conta (principal, adicionais, aliases e subdomínios), "
                "a configuração de hospedagem, incluindo o document root."
            ),
            "schema": _schema(
                {
                    "format": {"type": "string", "enum": ["hash", "list"]},
                    "hide_temporary_domains": boolean_integer,
                    "return_https_redirects_status": boolean_integer,
                }
            ),
            "examples": [{"format": "hash", "return_https_redirects_status": 1}],
        },
        {
            "id": "uapi.Email.list_forwarders",
            "title": "Listar encaminhadores",
            "description": "Lista os encaminhadores de um domínio da conta.",
            "schema": _schema({"domain": string, "regex": string}, ["domain"]),
            "examples": [{"domain": "example.com"}],
        },
        {
            "id": "uapi.Email.list_auto_responders",
            "title": "Listar respostas automáticas",
            "description": "Lista os autoresponders de um domínio da conta.",
            "schema": _schema({"domain": string, "regex": string}, ["domain"]),
            "examples": [{"domain": "example.com"}],
        },
        {
            "id": "uapi.EmailAuth.validate_current_spfs",
            "title": "Validar SPF",
            "description": "Valida o registro SPF publicado para um domínio da conta.",
            "schema": _schema({"domain": string}, ["domain"]),
            "examples": [{"domain": "example.com"}],
        },
        {
            "id": "uapi.EmailAuth.validate_current_dkims",
            "title": "Validar DKIM",
            "description": "Valida o registro DKIM publicado para um domínio da conta.",
            "schema": _schema({"domain": string}, ["domain"]),
            "examples": [{"domain": "example.com"}],
        },
        {
            "id": "uapi.Email.add_pop",
            "title": "Criar caixa de e-mail",
            "description": "Cria uma conta de e-mail com quota opcional.",
            "schema": _schema(
                {"email": string, "password": string, "domain": string, "quota": integer},
                ["email", "password", "domain"],
            ),
        },
        {
            "id": "uapi.Email.delete_pop",
            "title": "Excluir caixa de e-mail",
            "description": "Exclui uma conta de e-mail e seus dados.",
            "schema": _schema({"email": string, "domain": string}, ["email", "domain"]),
        },
        {
            "id": "uapi.Email.suspend_login",
            "title": "Suspender login de e-mail",
            "description": (
                "Bloqueia o login (IMAP/POP3/Webmail) de uma caixa de e-mail, preservando a "
                "caixa e as mensagens armazenadas."
            ),
            "schema": _schema({"email": string}, ["email"]),
        },
        {
            "id": "uapi.Email.suspend_incoming",
            "title": "Suspender recebimento de e-mail",
            "description": (
                "Bloqueia o recebimento de novas mensagens de uma caixa de e-mail, preservando "
                "a caixa e as mensagens já armazenadas."
            ),
            "schema": _schema({"email": string}, ["email"]),
        },
        {
            "id": "uapi.Email.unsuspend_login",
            "title": "Reativar login de e-mail",
            "description": "Remove a suspensão de login de uma caixa de e-mail.",
            "schema": _schema({"email": string}, ["email"]),
        },
        {
            "id": "uapi.Email.unsuspend_incoming",
            "title": "Reativar recebimento de e-mail",
            "description": "Remove a suspensão de recebimento de uma caixa de e-mail.",
            "schema": _schema({"email": string}, ["email"]),
        },
        {
            "id": "uapi.Ftp.list_ftp",
            "title": "Listar usuários FTP",
            "description": "Lista usuários FTP da conta cPanel.",
            "schema": _schema(),
        },
        {
            "id": "uapi.Ftp.list_ftp_with_disk",
            "title": "Listar usuários FTP com uso",
            "description": "Lista usuários FTP e seu consumo de disco.",
            "schema": _schema({"include_acct_types": string, "skip_acct_types": string}),
        },
        {
            "id": "uapi.Ftp.allows_anonymous_ftp",
            "title": "Verificar FTP anônimo",
            "description": "Informa se a conta aceita conexões FTP anônimas.",
            "schema": _schema(),
        },
        {
            "id": "uapi.Mysql.list_databases",
            "title": "Listar bancos MySQL",
            "description": "Lista bancos MySQL e uso da conta.",
            "schema": _schema(),
        },
        {
            "id": "database.query_readonly",
            "title": "Consultar banco de dados (somente leitura)",
            "description": (
                "Executa um único SELECT parametrizado contra um banco MySQL da conta, usando "
                "credenciais efêmeras de privilégio mínimo provisionadas sob demanda."
            ),
            "schema": _schema(
                {"database": string, "sql": string, "params": {"type": "array"}},
                ["database", "sql"],
            ),
            "examples": [
                {
                    "database": "acctalpha_app",
                    "sql": "SELECT id, email FROM users WHERE id = %s",
                    "params": [42],
                }
            ],
        },
        {
            "id": "database.transaction_execute",
            "title": "Executar transação no banco de dados",
            "description": (
                "Executa uma ou mais instruções UPDATE/DELETE/INSERT parametrizadas em uma "
                "única transação, com backup das linhas afetadas, dry-run e pós-validação."
            ),
            "schema": _schema(
                {
                    "database": string,
                    "statements": {
                        "type": "array",
                        "minItems": 1,
                        "items": _schema({"sql": string, "params": {"type": "array"}}, ["sql"]),
                    },
                },
                ["database", "statements"],
            ),
        },
        {
            "id": "workflow.database_migration_apply",
            "title": "Aplicar migration de banco de dados",
            "description": (
                "Aplica uma migration versionada e idempotente: reaplicar o mesmo migration_id "
                "com o mesmo conteúdo é um no-op seguro; conteúdo diferente é bloqueado. Reusa "
                "backup, dry-run e pós-validação de database.transaction_execute."
            ),
            "schema": _schema(
                {
                    "database": string,
                    "migration_id": string,
                    "statements": {
                        "type": "array",
                        "minItems": 1,
                        "items": _schema({"sql": string, "params": {"type": "array"}}, ["sql"]),
                    },
                },
                ["database", "migration_id", "statements"],
            ),
        },
        {
            "id": "workflow.dns_cname_ensure",
            "title": "Garantir registro CNAME",
            "description": (
                "Adiciona ou atualiza um CNAME em uma zona DNS da conta. Lê o serial atual, "
                "usa o fluxo tipado do cPanel e valida o CNAME depois da alteração."
            ),
            "schema": _schema(
                {
                    "zone": string,
                    "name": string,
                    "target": string,
                    "ttl": {"type": "integer", "minimum": 0},
                    "replace_existing": {"type": "boolean", "default": False},
                },
                ["zone", "name", "target", "ttl"],
            ),
            "examples": [
                {
                    "zone": "example.com",
                    "name": "selector1._domainkey",
                    "target": "selector1-example-com._domainkey.tenant.n-v1.dkim.mail.microsoft",
                    "ttl": 3600,
                }
            ],
        },
        {
            "id": "workflow.dns_txt_ensure",
            "title": "Garantir registro TXT",
            "description": (
                "Adiciona ou atualiza um TXT em uma zona DNS da conta. Um TXT existente no "
                "mesmo nome nunca é sobrescrito sem escolha explícita: selecione-o por "
                "match_prefix (como v=spf1), use replace_existing para trocar o único "
                "existente ou allow_multiple para adicionar mais um valor."
            ),
            "schema": _schema(
                {
                    "zone": string,
                    "name": string,
                    "value": string,
                    "ttl": {"type": "integer", "minimum": 0},
                    "replace_existing": {"type": "boolean", "default": False},
                    "allow_multiple": {"type": "boolean", "default": False},
                    "match_prefix": string,
                },
                ["zone", "name", "value", "ttl"],
            ),
            "examples": [
                {
                    "zone": "example.com",
                    "name": "@",
                    "value": "v=spf1 include:spf.protection.outlook.com -all",
                    "match_prefix": "v=spf1",
                    "replace_existing": True,
                    "ttl": 3600,
                },
                {
                    "zone": "example.com",
                    "name": "_dmarc",
                    "value": "v=DMARC1; p=none; rua=mailto:dmarc@example.com",
                    "ttl": 3600,
                },
            ],
        },
        {
            "id": "workflow.dns_a_ensure",
            "title": "Garantir registro A",
            "description": (
                "Adiciona ou atualiza um registro A (IPv4) em uma zona DNS da conta. Se já "
                "existir outro A no mesmo nome, exige replace_existing (edita o único "
                "existente) ou allow_multiple (adiciona mais um valor). Recusa nomes que "
                "já têm CNAME."
            ),
            "schema": _schema(
                {**dns_common, "address": string}, ["zone", "name", "address", "ttl"]
            ),
            "examples": [
                {"zone": "example.com", "name": "app", "address": "203.0.113.10", "ttl": 3600}
            ],
        },
        {
            "id": "workflow.dns_aaaa_ensure",
            "title": "Garantir registro AAAA",
            "description": (
                "Adiciona ou atualiza um registro AAAA (IPv6) em uma zona DNS da conta, com "
                "as mesmas regras de conflito do registro A."
            ),
            "schema": _schema(
                {**dns_common, "address": string}, ["zone", "name", "address", "ttl"]
            ),
            "examples": [
                {"zone": "example.com", "name": "app", "address": "2001:db8::10", "ttl": 3600}
            ],
        },
        {
            "id": "workflow.dns_mx_ensure",
            "title": "Garantir registro MX",
            "description": (
                "Adiciona ou atualiza um registro MX na zona DNS da conta. Um MX diferente "
                "no mesmo nome exige replace_existing ou allow_multiple (MX de backup). "
                "Complementa uapi.Email.change_mx, que altera o roteamento de e-mail do cPanel."
            ),
            "schema": _schema(
                {**dns_common, "priority": port_number, "exchange": string},
                ["zone", "name", "priority", "exchange", "ttl"],
            ),
            "examples": [
                {
                    "zone": "example.com",
                    "name": "@",
                    "priority": 0,
                    "exchange": "example-com.mail.protection.outlook.com",
                    "ttl": 3600,
                    "replace_existing": True,
                }
            ],
        },
        {
            "id": "workflow.dns_srv_ensure",
            "title": "Garantir registro SRV",
            "description": (
                "Adiciona ou atualiza um registro SRV (serviço, como _sip._tcp) na zona DNS "
                "da conta."
            ),
            "schema": _schema(
                {
                    **dns_common,
                    "priority": port_number,
                    "weight": port_number,
                    "port": {"type": "integer", "minimum": 1, "maximum": 65535},
                    "target": string,
                },
                ["zone", "name", "priority", "weight", "port", "target", "ttl"],
            ),
            "examples": [
                {
                    "zone": "example.com",
                    "name": "_sip._tcp",
                    "priority": 10,
                    "weight": 5,
                    "port": 5060,
                    "target": "sip.example.com",
                    "ttl": 3600,
                }
            ],
        },
        {
            "id": "workflow.dns_caa_ensure",
            "title": "Garantir registro CAA",
            "description": (
                "Adiciona ou atualiza um registro CAA (autoridades certificadoras permitidas). "
                "Tags diferentes coexistem; para a mesma tag exige replace_existing ou "
                "allow_multiple."
            ),
            "schema": _schema(
                {
                    **dns_common,
                    "flags": {"type": "integer", "enum": [0, 128], "default": 0},
                    "tag": {"type": "string", "enum": ["issue", "issuewild", "iodef"]},
                    "value": string,
                },
                ["zone", "name", "tag", "value", "ttl"],
            ),
            "examples": [
                {
                    "zone": "example.com",
                    "name": "@",
                    "tag": "issue",
                    "value": "letsencrypt.org",
                    "ttl": 3600,
                }
            ],
        },
        {
            "id": "workflow.dns_record_remove",
            "title": "Remover registro DNS",
            "description": (
                "Remove exatamente um registro DNS identificado por zona, nome, tipo e valor; "
                "usa serial e índice capturados na leitura anterior e valida a remoção. Para "
                "MX, SRV e CAA o valor é a lista de campos separados por espaço, como "
                "'10 mail.example.com'. Cópias idênticas do mesmo registro dão "
                "DNS_RECORD_NOT_UNIQUE, a menos que duplicates seja remove_all (remove todas) "
                "ou keep_one (mantém a primeira e remove as outras). As cópias saem uma por "
                "vez, com nova leitura da zona antes de cada remoção, e nunca além das contadas "
                "no prepare."
            ),
            "schema": _schema(
                {
                    "zone": string,
                    "name": string,
                    "record_type": {
                        "type": "string",
                        "enum": ["A", "AAAA", "CNAME", "TXT", "CAA", "MX", "SRV"],
                    },
                    "value": string,
                    "duplicates": {
                        "type": "string",
                        "enum": ["error", "remove_all", "keep_one"],
                        "default": "error",
                    },
                },
                ["zone", "name", "record_type", "value"],
            ),
            "examples": [
                {
                    "zone": "example.com",
                    "name": "selector1._domainkey",
                    "record_type": "CNAME",
                    "value": "selector1-example-com._domainkey.tenant.n-v1.dkim.mail.microsoft",
                }
            ],
        },
        {
            "id": "workflow.redirect_ensure",
            "title": "Garantir redirecionamento de domínio",
            "description": (
                "Cria um redirecionamento de um domínio da conta (ou de um caminho dele) para "
                "uma URL http/https. Idempotente: o mesmo redirecionamento vira noop. Um "
                "destino diferente para a mesma origem exige replace_existing (o cPanel não "
                "edita: remove e recria, restaurando o antigo se a recriação falhar). Recusa "
                "loops e URLs com credenciais. O modo www é conferido só entre sem www e com "
                "www: o cPanel lê both e with_www da mesma forma."
            ),
            "schema": _schema(
                {
                    "domain": string,
                    "destination": string,
                    "src": {"type": "string", "minLength": 1, "default": "/"},
                    "type": {"type": "string", "enum": ["permanent", "temp"]},
                    "wildcard": {"type": "boolean", "default": False},
                    "www": {"type": "string", "enum": ["both", "without_www", "with_www"]},
                    "replace_existing": {"type": "boolean", "default": False},
                },
                ["domain", "destination"],
            ),
            "examples": [
                {"domain": "example.com", "destination": "https://www.example.org/"},
                {
                    "domain": "example.com",
                    "src": "/old",
                    "destination": "https://example.com/new",
                    "type": "temp",
                },
            ],
        },
        {
            "id": "workflow.redirect_remove",
            "title": "Remover redirecionamento de domínio",
            "description": (
                "Remove exatamente um redirecionamento, identificado por domínio, caminho de "
                "origem e destino, e confirma que ele saiu da listagem."
            ),
            "schema": _schema(
                {
                    "domain": string,
                    "destination": string,
                    "src": {"type": "string", "minLength": 1, "default": "/"},
                },
                ["domain", "destination"],
            ),
            "examples": [{"domain": "example.com", "destination": "https://www.example.org/"}],
        },
        {
            "id": "workflow.subdomain_remove",
            "title": "Remover subdomínio",
            "description": (
                "Remove um subdomínio da conta (por exemplo app.example.com). Só aceita um "
                "domínio listado como subdomínio da própria conta; o domínio principal, os "
                "adicionais e os estacionados são recusados. O document root não é apagado e "
                "é informado no resultado, para ser movido para a lixeira à parte. Exige a "
                "frase de confirmação."
            ),
            "schema": _schema({"domain": string}, ["domain"]),
            "examples": [{"domain": "app.example.com"}],
        },
        {
            "id": "workflow.trash_empty",
            "title": "Esvaziar a lixeira da conta",
            "description": (
                "Apaga de vez tudo o que está na lixeira da conta (~/.trash), sem volta. O "
                "prepare lista os itens, inclusive os ocultos, com tamanho e data, e a execução "
                "recusa com TRASH_CHANGED se a lixeira mudou desde então: um item enviado depois "
                "da aprovação nunca é apagado por ela. Lixeira vazia vira noop. Confirma pela "
                "listagem e relata o que sobrar se o cPanel não conseguir apagar algum item. "
                "Exige a frase de confirmação."
            ),
            "schema": _schema(),
            "examples": [{}],
            "risk": Risk.DESTRUCTIVE,
            "role": Role.ADMIN,
            "profile": "operator",
        },
        {
            "id": "workflow.images_publish",
            "title": "Publicar imagens em public_html",
            "description": (
                "Publica imagens já enviadas ao staging (com o comando reseller-mcp-upload, que "
                "devolve os staging_id) em um diretório existente dentro de public_html. Aceita "
                "até 20 imagens PNG, JPEG, WebP, GIF ou AVIF por ação; nunca sobrescreve um "
                "arquivo existente (use um nome novo, por exemplo com sufixo -02). Cada imagem é "
                "verificada pela listagem e, quando o diretório pertence a um domínio, pelo "
                "SHA-256 da URL pública. Nunca envie o conteúdo da imagem em argumentos."
            ),
            "schema": _schema(
                {
                    "dir": string,
                    "items": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 20,
                        "items": _schema(
                            {
                                "staging_id": {"type": "string", "pattern": "^[0-9a-f]{32}$"},
                                "name": {"type": "string", "minLength": 5, "maxLength": 104},
                            },
                            ["staging_id"],
                        ),
                    },
                },
                ["dir", "items"],
            ),
            "examples": [
                {
                    "dir": "public_html/mail-campanha/images",
                    "items": [
                        {"staging_id": "0123456789abcdef0123456789abcdef"},
                        {
                            "staging_id": "fedcba9876543210fedcba9876543210",
                            "name": "hero-02.jpg",
                        },
                    ],
                }
            ],
        },
        {
            "id": "workflow.git_clone",
            "title": "Clonar repositório Git do GitHub",
            "description": (
                "Clona um repositório do GitHub para ~/repositories/<name> da conta. Só aceita "
                "remotes dos owners permitidos (Semeion-Tech, LucioRibeiro-IHC e "
                "OMC-Media-DRUM-DEV) e nunca com usuário, senha ou token na URL: repositório "
                "privado é clonado por SSH com a chave que já está na conta, que este serviço "
                "não lê nem grava. Repetir o mesmo clone é um no-op. Exige a frase de "
                "confirmação."
            ),
            "schema": _schema(
                {
                    "url": string,
                    "name": {"type": "string", "minLength": 1, "maxLength": 64},
                    "branch": {"type": "string", "minLength": 1, "maxLength": 100},
                },
                ["url"],
            ),
            "examples": [
                {"url": "https://github.com/Semeion-Tech/site.git"},
                {"url": "git@github.com:OMC-Media-DRUM-DEV/site.git", "branch": "main"},
            ],
        },
        {
            "id": "uapi.SubDomain.addsubdomain",
            "title": "Criar subdomínio",
            "description": (
                "Cria um subdomínio de um domínio que já existe na conta. O document root "
                "(dir) fica confinado a public_html. Confirma pela listagem de domínios."
            ),
            "schema": _schema(
                {
                    "domain": {
                        "type": "string",
                        "pattern": "^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$",
                    },
                    "rootdomain": string,
                    "dir": string,
                    "canoff": boolean_integer,
                },
                ["domain", "rootdomain"],
            ),
            "examples": [{"domain": "app", "rootdomain": "example.com", "dir": "public_html/app"}],
        },
        {
            "id": "uapi.Fileman.get_file_content",
            "title": "Ler arquivo",
            "description": "Lê um arquivo dentro da conta cPanel.",
            "schema": _schema({"dir": string, "file": string}, ["dir", "file"]),
            "risk": Risk.SENSITIVE_READ,
            "role": Role.ADMIN,
            "sensitive_output": True,
        },
        {
            "id": "api2.Fileman.listfiles",
            "title": "Listar diretório (API 2)",
            "description": (
                "Lista arquivos e diretórios de um caminho dentro da conta, relativo ao home "
                "(por exemplo public_html). Usa a API 2 do cPanel, restrita a esta função; "
                "não lê o conteúdo dos arquivos."
            ),
            "schema": _schema(
                {
                    "dir": string,
                    "types": {"type": "string", "pattern": "^(file|dir)(\\|(file|dir))*$"},
                    "showdotfiles": boolean_integer,
                },
                ["dir"],
            ),
            "examples": [{"dir": "public_html", "types": "file|dir", "showdotfiles": 0}],
        },
        {
            "id": "api2.Fileman.mkdir",
            "title": "Criar diretório",
            "description": (
                "Cria um diretório dentro de public_html (caminho relativo ao home). path é o "
                "diretório pai, que já deve existir, e name o nome do novo diretório. Confirma "
                "pela listagem do diretório pai."
            ),
            "schema": _schema(
                {
                    "path": string,
                    "name": {
                        "type": "string",
                        "pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$",
                    },
                    "permissions": {"type": "string", "enum": ["0755", "0750", "0700"]},
                },
                ["path", "name"],
            ),
            "examples": [{"path": "public_html", "name": "assets", "permissions": "0755"}],
        },
        {
            "id": "api2.Fileman.fileop",
            "title": "Copiar, mover ou enviar para a lixeira",
            "description": (
                "Opera sobre um arquivo ou diretório dentro de public_html: trash envia para a "
                "lixeira da conta (recuperável); copy e move exigem destfiles, também dentro de "
                "public_html, e não aceitam destino dentro da própria origem. O próprio "
                "public_html não pode ser origem. Só essas três operações são aceitas; exige a "
                "frase de confirmação."
            ),
            "schema": _schema(
                {
                    "op": {"type": "string", "enum": ["trash", "copy", "move"]},
                    "sourcefiles": string,
                    "destfiles": string,
                },
                ["op", "sourcefiles"],
            ),
            "examples": [
                {"op": "trash", "sourcefiles": "public_html/old-assets"},
                {"op": "copy", "sourcefiles": "public_html/a", "destfiles": "public_html/b"},
                {"op": "move", "sourcefiles": "public_html/a", "destfiles": "public_html/b"},
            ],
            "risk": Risk.DESTRUCTIVE,
            "role": Role.ADMIN,
            "profile": "operator",
        },
        {
            "id": "uapi.VersionControl.retrieve",
            "title": "Listar repositórios Git",
            "description": (
                "Lista os repositórios Git gerenciados pelo cPanel na conta, com a raiz, o "
                "branch e a URL do remoto. Usuário, senha ou token embutidos na URL são "
                "mascarados."
            ),
            "schema": _schema(),
        },
        {
            "id": "uapi.VersionControlDeployment.retrieve",
            "title": "Estado dos deploys Git",
            "description": (
                "Lista o estado dos deploys dos repositórios Git da conta. Só existe para "
                "repositórios com .cpanel.yml versionado, ao menos um branch e árvore limpa."
            ),
            "schema": _schema(),
        },
        {
            "id": "uapi.Fileman.list_files",
            "title": "Listar arquivos e diretórios",
            "description": "Retorna um inventário de metadados, sem ler o conteúdo dos arquivos.",
            "schema": _schema(
                {
                    "dir": string,
                    "show_hidden": boolean_integer,
                    "types": {"type": "string", "pattern": "^(file|dir)(\\|(file|dir))*$"},
                    "only_these_files": string,
                },
                ["dir"],
            ),
            "examples": [{"dir": "public_html", "show_hidden": 0, "types": "file|dir"}],
        },
        {
            "id": "uapi.Fileman.save_file_content",
            "title": "Salvar arquivo",
            "description": (
                "Grava um arquivo de texto dentro de public_html (dir relativo ao home, file um "
                "nome simples, até 8192 caracteres; arquivos maiores vão por Git). Arquivos "
                "com segredos (.env, wp-config.php, chaves) são recusados. Gravar um arquivo "
                "que o servidor executa ou obedece (.php, .htaccess, .user.ini, scripts) exige "
                "a frase de confirmação. Confirma pelo conteúdo lido de volta."
            ),
            "schema": _schema(
                {
                    "dir": string,
                    "file": string,
                    "content": {"type": "string", "minLength": 1, "maxLength": 8192},
                },
                ["dir", "file", "content"],
            ),
            "examples": [
                {"dir": "public_html", "file": "robots.txt", "content": "User-agent: *\nAllow: /"}
            ],
        },
        {
            "id": "uapi.Backup.list_backups",
            "title": "Listar backups",
            "description": "Lista backups disponíveis para a conta cPanel.",
            "schema": _schema(),
        },
        {
            "id": "uapi.Bandwidth.query",
            "title": "Consultar banda da conta",
            "description": "Retorna consumo de banda limitado à conta cPanel selecionada.",
            "schema": _schema(
                {
                    "grouping": {
                        "type": "string",
                        "pattern": (
                            "^(domain|protocol|year|year_month|year_month_day)"
                            "(\\|(domain|protocol|year|year_month|year_month_day)){0,2}$"
                        ),
                    },
                    "domains": string,
                    "protocols": string,
                    "interval": {"type": "string", "enum": ["daily", "hourly", "5min"]},
                    "start": integer,
                    "end": integer,
                    "timezone": string,
                },
                ["grouping"],
            ),
            "examples": [{"grouping": "domain|year_month", "interval": "daily"}],
        },
        {
            "id": "uapi.LangPHP.php_get_vhost_versions",
            "title": "Consultar PHP dos domínios",
            "description": (
                "Retorna versão PHP, document root e estado do PHP-FPM por virtual host."
            ),
            "schema": _schema({"vhost": string}),
            "examples": [{"vhost": "example.com"}],
        },
        {
            "id": "uapi.SSL.list_ssl_items",
            "title": "Listar certificados SSL",
            "description": (
                "Lista apenas certificados públicos SSL de um domínio, sem chaves privadas."
            ),
            "schema": _schema(
                {"domains": string, "item": {"type": "string", "const": "crt"}},
                ["domains", "item"],
            ),
            "examples": [{"domains": "example.com", "item": "crt"}],
            "required_features": ["sslmanager"],
        },
        {
            "id": "uapi.SSL.installed_hosts",
            "title": "Certificados instalados por site",
            "description": (
                "Lista os sites da conta, seus domínios e as informações do certificado "
                "instalado em cada um. Não devolve chaves privadas."
            ),
            "schema": _schema(),
            "required_features": ["sslinstall"],
        },
        {
            "id": "uapi.SSL.list_certs",
            "title": "Listar certificados da conta",
            "description": (
                "Lista os certificados SSL da conta com nome comum, emissor, validade e "
                "domínios alternativos."
            ),
            "schema": _schema(),
            "required_features": ["sslmanager"],
        },
        {
            "id": "uapi.SSL.get_autossl_problems",
            "title": "Problemas do AutoSSL",
            "description": ("Lista os domínios da conta com problemas no AutoSSL."),
            "schema": _schema(),
            "required_features": ["sslinstall"],
        },
        {
            "id": "uapi.SSL.get_autossl_excluded_domains",
            "title": "Domínios excluídos do AutoSSL",
            "description": ("Lista os domínios da conta excluídos do AutoSSL."),
            "schema": _schema(),
        },
        {
            "id": "uapi.SSL.get_autossl_pending_queue",
            "title": "Fila pendente do AutoSSL",
            "description": ("Lista os domínios da conta que aguardam na fila do AutoSSL."),
            "schema": _schema(),
            "required_features": ["sslinstall"],
        },
        {
            "id": "uapi.SSL.is_autossl_check_in_progress",
            "title": "Verificação do AutoSSL em andamento",
            "description": ("Informa se há uma verificação do AutoSSL em andamento para a conta."),
            "schema": _schema(),
            "required_features": ["sslinstall"],
        },
        {
            "id": "uapi.SSL.is_sni_supported",
            "title": "Servidor suporta SNI",
            "description": ("Informa se o servidor da conta suporta SNI para certificados."),
            "schema": _schema(),
            "required_features": ["sslinstall"],
        },
        {
            "id": "uapi.WebVhosts.list_ssl_capable_domains",
            "title": "Domínios aptos a SSL",
            "description": ("Lista os domínios da conta que podem receber certificado SSL."),
            "schema": _schema(),
        },
        {
            "id": "uapi.SSL.can_ssl_redirect",
            "title": "Verificar redirecionamento HTTPS",
            "description": (
                "Informa se o cPanel consegue gerenciar redirecionamentos HTTPS da conta."
            ),
            "schema": _schema(),
        },
    ]
    capabilities: list[Capability] = []
    for definition in definitions:
        capability_id = definition["id"]
        api_name, *rest = capability_id.split(".")
        if api_name in {"uapi", "api2"}:
            module, function = rest
            api = ApiFamily.UAPI if api_name == "uapi" else ApiFamily.API2
        elif api_name in {"workflow", "database"}:
            module, function = None, rest[0]
            api = ApiFamily.WORKFLOW
        else:
            module, function = None, rest[0]
            api = ApiFamily.WHM
        risk, role, profile = classify(capability_id)
        risk = definition.get("risk", risk)
        role = definition.get("role", role)
        profile = definition.get("profile", profile)
        capabilities.append(
            Capability(
                id=capability_id,
                api=api,
                module=module,
                function=function,
                title=definition["title"],
                description=definition["description"],
                risk=risk,
                required_role=role,
                upstream_profile=profile,
                input_schema=definition["schema"],
                examples=definition.get("examples", []),
                required_features=definition.get("required_features", []),
                sensitive_output=definition.get("sensitive_output", False),
                documentation_url=definition.get("documentation_url"),
                schema_source="official_cpanel_docs",
                curated=True,
            )
        )
    return capabilities


class Catalog:
    def __init__(self, live_path: Path):
        self.live_path = live_path

    def load(self) -> list[Capability]:
        by_id = {cap.id: cap for cap in curated_capabilities()}
        if not self.live_path.exists():
            return sorted(by_id.values(), key=lambda item: item.id)
        raw = json.loads(self.live_path.read_text(encoding="utf-8"))
        live_whm = set(raw.get("whm", []))
        live_uapi = set(raw.get("uapi", []))
        for capability in by_id.values():
            # Workflow capabilities are implemented by this service, not advertised by
            # the upstream WHM/UAPI catalog. Their availability is therefore independent
            # of the live cPanel operation inventory.
            if capability.api in {ApiFamily.WORKFLOW, ApiFamily.API2}:
                continue
            live_key = (
                capability.function
                if capability.api == ApiFamily.WHM
                else f"{capability.module}::{capability.function}"
            )
            live_set = live_whm if capability.api == ApiFamily.WHM else live_uapi
            if live_key not in live_set:
                capability.available = False
                capability.availability_reason = "Not advertised by the live cPanel server"
        for function in live_whm:
            capability_id = f"whm.{function}"
            if capability_id in by_id:
                continue
            by_id[capability_id] = self._advanced(ApiFamily.WHM, None, function)
        for operation in live_uapi:
            module, function = operation.split("::", 1)
            capability_id = f"uapi.{module}.{function}"
            if capability_id in by_id:
                continue
            by_id[capability_id] = self._advanced(ApiFamily.UAPI, module, function)
        return sorted(by_id.values(), key=lambda item: item.id)

    @staticmethod
    def _advanced(api: ApiFamily, module: str | None, function: str) -> Capability:
        capability_id = f"{api.value}.{module + '.' if module else ''}{function}"
        risk, role, profile = classify(capability_id)
        blocked = function in BLOCKED_FUNCTIONS or bool(PRIVILEGED.search(capability_id))
        return Capability(
            id=capability_id,
            api=api,
            module=module,
            function=function,
            title=function.replace("_", " "),
            description=(
                "Operação avançada descoberta no servidor. Parâmetros são validados pelo cPanel; "
                "consulte a documentação antes de executar."
            ),
            risk=risk,
            required_role=Role.ADMIN if not blocked else Role.ADMIN,
            upstream_profile=profile,
            input_schema={"type": "object", "additionalProperties": True},
            available=not blocked,
            availability_reason="Blocked by harness policy" if blocked else None,
            sensitive_output=risk in {Risk.SENSITIVE_READ, Risk.PRIVILEGED},
            schema_source="live_discovery_untyped",
            curated=False,
        )
