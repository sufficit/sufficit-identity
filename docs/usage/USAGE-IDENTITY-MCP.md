# USAGE-IDENTITY-MCP — Vault and self-service tools

O Identity expõe um servidor MCP compacto no endpoint `/api/mcp` quando a
superfície opcional de Management está habilitada. O prefixo acompanha
`Sufficit:Identity:Management:RoutePrefix`; portanto, com o prefixo padrão, a
rota é `/api/mcp`.

## Habilitação

O host precisa registrar o Management normalmente:

```json
{
  "Sufficit": {
    "Identity": {
      "Management": {
        "Enabled": true,
        "RequireAuthorization": true
      }
    }
  }
}
```

O MCP exige um access token Bearer autenticado com o scope `identity.mcp`. O
token também precisa conter `sub`; esse subject é a única identidade usada
pelas ferramentas `me_*` e pelo contexto pessoal do Vault. O scope não concede
`identity.management`, capabilities administrativas nem acesso a contextos
compartilhados.

## Como as aplicações se conectam

O próprio Identity é o Authorization Server, então o cliente MCP negocia
o acesso por OAuth, sem exigir que o usuário copie tokens para a configuração.

### Clientes MCP (Claude Code, VS Code, Claude Desktop)

Basta apontar para a URL; o login abre no navegador:

```sh
claude mcp add --transport http sufficit-identity https://identity.example.com/api/mcp
```

O que acontece por baixo (não precisa configurar nada disso):

1. o cliente chama `/api/mcp` sem token e recebe `401` com
   `WWW-Authenticate: Bearer resource_metadata="https://identity.example.com/.well-known/oauth-protected-resource"`;
2. lê esse documento (RFC 9728) e descobre o Authorization Server — o próprio
   Identity;
3. lê `/.well-known/openid-configuration` e executa Authorization Code + PKCE
   no navegador;
4. solicita `identity.mcp` e usa o access token resultante em todas as chamadas.

O `sub` desse token é **o seu usuário** — é ele que define o vault pessoal
(`user-<sub>`) e o alvo das ferramentas `me_*`.

Pré-requisito para o passo 3: o cliente precisa existir no Identity. Duas
formas:

- **Registro dinâmico (recomendado para ferramentas de terceiros):** habilite
  `Sufficit:Identity:Mcp:Dcr:Enabled=true` (RFC 7591, `/connect/register`). É
  opt-in e, por padrão, exige um initial access token
  (`Sufficit:Identity:Mcp:Dcr:InitialAccessToken`, resolvido pelo vault) —
  mantenha essa exigência ligada. Inclua `identity.mcp` em `AllowedScopes` para
  esse fluxo privilegiado; o perfil anônimo deliberadamente não recebe scopes
  de API.
- **Client fixo:** registre um client público com PKCE e o redirect URI do
  cliente MCP (Claude Code usa `http://localhost:<porta>/callback`) e conceda a
  permissão OpenIddict `scp:identity.mcp`.

### Concessão automática para clientes confiáveis

`Sufficit:Identity:Mcp:ImplicitClientIds` lista os clients que a implantação
trata assim. Não há valor embutido: nem no código, nem no
`appsettings.json.template` (que vem com a lista vazia). Cada implantação
declara os seus no próprio `appsettings.json`, que não é versionado. Na
inicialização, o servidor cria o scope `identity.mcp` quando necessário e
reconcilia a permissão de cada client listado. Em device-code,
authorization-code e refresh, esses clients recebem o scope implicitamente.
Assim uma instalação antiga se corrige na próxima renovação do token, sem novo
login.

A allowlist é uma fronteira de segurança: não adicione clientes de terceiros.
Mesmo com o scope, cada chamada de Vault continua presa ao contexto
`user-<sub>`.

### Aplicações de serviço (sem usuário)

Um daemon que só precisa ler segredos compartilhados usa `client_credentials`
e o `Sufficit.Identity.Vault.Client` REST — **não** o MCP. Motivo: nesse fluxo
não existe usuário, então não há vault pessoal nem `me_*`; o client precisa das
capabilities de vault e sempre informa um `contextId` explícito.

### Token manual (depuração)

```sh
curl -s -X POST https://identity.example.com/connect/token \
  -d grant_type=client_credentials -d client_id=... -d client_secret=... \
  -d scope=identity.management | jq -r .access_token
```

## Handshake

Envie `initialize` com o Bearer token:

```http
POST /api/mcp
Authorization: Bearer <access-token>
Content-Type: application/json

{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}
```

A resposta devolve `mcp-session-id`. Envie esse header em todas as requisições
seguintes. A sessão expira após 30 minutos de inatividade e fica vinculada ao
`sub` que a criou; outro usuário não consegue reutilizá-la.

## Ferramentas

As ferramentas de Vault são `vault_prepare_entry`, `vault_list`, `vault_get_info`, `vault_save`,
`vault_delete` e `vault_resolve`. Sem `contextId`, elas operam no contexto
pessoal `user-<sub>`. Um contexto explícito é uma operação compartilhada e
exige a capability correspondente:

- leitura (`vault_list`, `vault_get_info`): `identity.secrets.read`;
- escrita (`vault_save`, `vault_delete`): `identity.secrets.manage`;
- resolução em texto claro (`vault_resolve`):
  `identity.secrets.resolve`.

`vault_resolve` só responde quando `confirmPlaintext=true`. Toda resolução,
inclusive segredo ausente ou expirado, é registrada na auditoria. Listagem e
metadados nunca incluem valores.

As ferramentas de self-service são `me_get`, `me_update`,
`me_sessions_list`, `me_session_revoke`, `me_authorizations_list` e
`me_authorization_revoke`. Elas só leem ou alteram objetos pertencentes ao
subject autenticado. Troca de senha, e-mail e MFA permanece na UI com
verificação de step-up e não é exposta ao agente.

## Delegate partitions and scope labels

Every entry returned by `vault_list` and `vault_get_info` (and by the personal Vault HTTP list)
carries a `scope` object, so a caller never has to guess where an entry lives:

| `scope.kind` | Meaning |
|---|---|
| `personal` | The person's personal Vault, shared with their delegates. |
| `partition` | Belongs to one delegated credential of this person; `scope.partition` is its label. |
| `shared` | A shared context, named by `contextId`. |
| `global` | Shared by the whole deployment. |

A **partition** is the set of personal entries whose first path segment is the label (a UUID) of
a delegated credential, for example `6bfda9ed-…/service/token`. A delegate reads and writes its
own partition and the `personal` entries. Another delegate's partition does not exist for it:
not listed, not resolved, not writable, and answered with the same words as a missing entry. The
person (any credential without a delegate label) sees and manages every partition. The broker's
records under `integrations/oauth/` are closed to every delegate.

## Vault pessoal por HTTP

Clientes first-party que precisam implementar um secret store
podem usar a superfície fina protegida pelo mesmo scope:

```http
PUT /api/vault/personal/secrets/my-app/device-1/external/github-token
Authorization: Bearer <token-com-identity.mcp>
Content-Type: application/json

{"value":"...","expiresAtUtc":null}
```

- `GET /api/vault/personal/secrets/{nome}` resolve o valor e audita a operação;
- `GET /api/vault/personal/secrets` lista somente metadados do cofre pessoal;
- `PUT` cria ou rotaciona;
- `DELETE` remove;
- `404` significa ausente e `410` expirado.

O cliente nunca envia `contextId`. O servidor deriva exclusivamente
`user-<sub>`, impedindo leitura cruzada entre usuários e acesso a contextos
compartilhados.

O perfil próprio usado por clientes first-party fica em
`GET /api/account/personal`, protegido pelo mesmo scope. A resposta contém os
dados da conta e a URL de avatar resolvida pelo tema ativo. O subject vem
exclusivamente do bearer; não há parâmetro para selecionar outro usuário.

## Integração com clientes externos

Clientes MCP e REST de Vault acessam o mesmo named-secret store do Identity.
Namespaces como `ai/<referência>` podem organizar segredos de agentes;
contextos pessoais continuam no formato `user-<guid>`, sem fallback para um
contexto global.

Para validar a composição local:

```sh
dotnet test src/tests/Sufficit.Identity.Tests.csproj --filter FullyQualifiedName~IdentityMcpTests
```

## Auto-registro (DCR) e o console de registros

Habilitar o auto-registro:

```json
{
  "Sufficit": {
    "Identity": {
      "Mcp": {
        "Dcr": {
          "Enabled": true,
          "RequireInitialAccessToken": false
        }
      }
    }
  }
}
```

Com `RequireInitialAccessToken=false` qualquer cliente MCP se registra sozinho,
mas o registro é **anônimo** e o cliente nasce restrito ao perfil de login
interativo — imposto no servidor, não por configuração:

- público (sem client secret) e obrigatoriamente PKCE;
- grants apenas `authorization_code` e `refresh_token`
  (`Sufficit:Identity:Mcp:Dcr:AnonymousGrantTypes`);
- escopos apenas `openid`, `profile`, `email`, `offline_access`
  (`Sufficit:Identity:Mcp:Dcr:AnonymousScopes`) — nenhum escopo de API ou
  administrativo, portanto o client não alcança o Management;
- pedidos fora desse perfil são **recusados** (400), nunca reduzidos em
  silêncio.

Mantendo `RequireInitialAccessToken=true`, o registro segue exigindo o token
inicial e pode receber o que a allowlist geral (`AllowedGrantTypes` /
`AllowedScopes`) permitir.

Todo cliente criado por DCR é carimbado com sua procedência (origem, instante,
endereço de origem e user-agent). Consulte em:

- **UI:** *Aplicações → Registros automáticos* (`/clients/registrations`) —
  lista, mostra de onde veio cada registro e permite revogar (remove tokens e
  consentimentos junto, com auditoria).
- **API:** `GET /api/clients?origin=dcr` — a listagem traz `origin`,
  `registeredAtUtc`, `registeredAnonymously`, `registeredFromAddress` e
  `registeredUserAgent`. Revogação: `DELETE /api/clients/{clientId}`.


## Cadastro guiado sem chave na conversa

Para solicitar uma chave ao usuário, descobrir e chamar `vault_prepare_entry`
com `name`, sem valor e sem `contextId`. Por exemplo:

```json
{"name":"service/production/api-key"}
```

A ferramenta retorna `url` absoluta, `secretName` canônico, `exists`, `status`
e `saved=false`. Não cria segredo vazio. Apresentar a URL retornada sem
reconstruí-la. Em produção, a URL tem o formato:

```text
https://identity.example.com/vault/new?name=service%2Fproduction%2Fapi-key
```

Esse exemplo descreve o contrato; sua disponibilidade depende da publicação.
A página exige autenticação, mostra o nome preparado e recebe somente o valor.
O proprietário vem da sessão autenticada, nunca da URL. O usuário deve usar a
mesma conta Identity usada pelo cliente solicitante. Nenhum parâmetro aceita segredo,
proprietário ou destino externo de retorno. Se a entrada já existir, a página
informa que salvar substituirá o valor anterior.

A página tenta ler a área de transferência depois de iniciar a interação.
Quando o navegador recusar, oferece **Colar** e colagem manual. Texto digitado
enquanto uma leitura está pendente não é substituído por essa leitura. Não há
salvamento automático. O suporte depende de HTTPS e das permissões do navegador:
https://developer.mozilla.org/en-US/docs/Web/API/Clipboard/readText

Depois que o usuário disser que salvou, chamar `vault_get_info` com exatamente
o `secretName` retornado, sem `contextId`. Neste exemplo:
`personal/service/production/api-key`. Isso verifica somente existência/estado,
sem resolver o valor. `vault_resolve` não é necessário para essa conferência.

Uma chave salva não prova conectividade autenticada com o provedor. A operação
posterior deve consumir a referência internamente na integração, sem devolver a
chave à conversa. O cadastro guiado apenas armazena a credencial; operações do
serviço externo pertencem à integração consumidora.
