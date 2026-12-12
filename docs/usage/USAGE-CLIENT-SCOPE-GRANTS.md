# Escopos privilegiados e segredo por referência ao Vault

Duas regras do cadastro de aplicações OAuth (plano A2):

- um operador só coloca numa aplicação o escopo privilegiado que ele próprio
  pode conceder;
- o segredo de uma aplicação nova chega por **referência a um segredo do
  Vault**, não em texto claro.

## Escopos privilegiados

A mesma decisão vale para as quatro entradas que gravam escopos num cliente:
criação/edição pelo Management (API e tela), aplicação/pré-visualização de
manifesto de provisionamento, registro dinâmico (`/connect/register`) e
cliente por documento de metadados (CIMD).

Ordem da decisão, por escopo pedido:

1. **Piso reservado** — `Management:ReservedApiScopes` (por padrão
   `identity.management` e `scim`). Recusado sempre, em qualquer modo e para
   qualquer operador: `scope_reserved`.
2. Escopo que não é privilegiado, ou que o cliente **já tem** — permitido.
   Manter um escopo não é expansão; só o que entra de novo precisa de
   autoridade.
3. Sem operador (registro dinâmico, CIMD, chamada sem sessão) —
   `scope_grant_operator_required`.
4. Operador sem a capacidade exigida — `scope_grant_capability_missing`.

As capacidades do operador são as **resolvidas** pelo Management: papéis
mapeados, claims `permission`, o subconjunto delegado num token de operador e
os papéis de um usuário de sistema. Um token de provisionamento só carrega as
duas capacidades de provisionamento e, por isso, não concede escopo
privilegiado novo.

### Configuração

```json
{
  "Sufficit": {
    "Identity": {
      "Management": {
        "ClientScopeGrants": {
          "Mode": "Observe",
          "PrivilegedScopes": [
            { "Scope": "reports.admin" },
            { "Scope": "ledger.write", "Capability": "identity.secrets.manage" }
          ]
        }
      }
    }
  }
}
```

- Sem `Capability`, o escopo exige `identity.scopes.grant` (capacidade nova do
  catálogo; administrador pleno já a tem).
- Capacidade fora do catálogo ou escopo repetido impede a inicialização.
- A lista começa vazia: sem configuração, nada além do piso é privilegiado.

### Rollout

- `Observe` (padrão): a recusa é registrada e a operação segue. Linha de
  auditoria com `operationOutcome=observed`,
  `authorizationOutcome=allowed:scope_grant_observe`.
- `Enforce`: a operação é recusada. Management e provisionamento respondem
  `403` com `reasonCode` e `requiredPermission`; o registro dinâmico responde
  `400 invalid_client_metadata` com `reason_code`; o CIMD cria o cliente sem
  o escopo recusado.

Cada recusa (observada ou aplicada) grava uma linha em
`managementauditevents`: `capability` = capacidade que faltou, `resourceId` =
client id, `reasonCode` estável e, em `afterJson`, origem, modo, grants e os
escopos recusados. O registro dinâmico usa `operatorSubject =
source:dynamicregistration` e soma no contador
`identity.security.policy.decisions` (`policy=client_scope_grant`). O CIMD só
registra em log.

Com escopos privilegiados configurados e modo `Observe`, a checagem de postura
aponta `management-client-scope-grants-observe` (aviso, não bloqueia).

Para passar a `Enforce`: consultar as linhas observadas
(`reasonCode like 'scope_grant_%' and operationOutcome = 'observed'`), conceder
a capacidade a quem deve tê-la ou corrigir o cliente/manifesto, e então trocar
o modo.

## Adicionar um escopo sem regravar o cliente

Envie `PUT /api/clients/{clientId}/scopes/{scopeName}` com
`{"expectedVersion":"<versão retornada pela consulta do cliente>"}`.
A operação retorna `204` após conceder o escopo. Repetir a concessão já
aplicada retorna `204` sem gravar outro evento. Quando o escopo ainda falta
e a versão mudou, a API retorna `409` e é necessário reler o cliente.

A operação preserva as permissões e os parâmetros OAuth existentes, exige
a capacidade de atualizar o cliente e aplica a política de concessão ao
novo escopo. O escopo precisa estar cadastrado. Clientes gerenciados por
manifesto continuam sendo alterados pelo manifesto.

## Segredo por referência

`POST /api/clients` e `PUT /api/clients/{clientId}` aceitam:

```json
{
  "secretReference": { "name": "clients/reports/secret", "contextId": "global" }
}
```

- `name` é o caminho do segredo nomeado no Vault; `contextId` é opcional
  (`global`).
- O serviço resolve o segredo pelo próprio serviço de Vault do Management, com
  a autorização do operador: exige `identity.secrets.resolve` e a concessão do
  namespace, e a resolução fica no diário do Vault. Quem não pode ler o
  segredo não o transforma em credencial.
- O valor é gravado como hash na aplicação e nunca volta na resposta. A
  aplicação guarda só a origem (`identity:management:secret-reference`, por
  exemplo `global:clients/reports/secret`).
- Na criação, a referência torna a aplicação confidencial. Na edição, troca o
  segredo de uma aplicação confidencial; `null` mantém o segredo atual.
- Erros: `client_secret_reference_not_found`, `client_secret_reference_expired`,
  `client_secret_reference_invalid`,
  `client_secret_reference_requires_confidential` (edição de aplicação
  pública), `vault_required` (Vault desligado) e `403` sem capacidade de Vault.

### Rotação e credenciais adicionais

Consulte `GET /api/clients/{clientId}/credentials` e use o campo
`maximumActiveAdditionalSharedSecrets` para conhecer o limite da instalação.
O padrão é 15 adicionais, além do segredo principal. A instalação pode
reduzir esse limite. Segredos agendados já ocupam uma vaga. No limite,
a criação de outro segredo adicional retorna HTTP 409 com o código
`client_credential_limit_reached`. Expirar ou revogar um adicional libera
uma vaga. Para permitir a rotação com sobreposição, mantenha uma vaga livre.
Consulte [capacidade e rotação](../architecture/ARCHITECTURE-CLIENT-AUTHENTICATION-CREDENTIALS.md#capacidade-e-rotação)
antes de alterar o limite nas réplicas.

`POST /api/clients/{clientId}/secret/rotate` e
`POST /api/clients/{clientId}/credentials` também aceitam `secretReference`.
Envie `generate=false` explicitamente (o padrão continua `true`), sem
`clientSecret`, e a versão atual (`expectedVersion` na rotação;
`expectedClientVersion` e `label` na criação de credencial).

A resolução usa a mesma autorização e auditoria do Vault. Referência ausente,
expirada ou sem autorização não substitui a credencial atual. Referência junto
com `generate=true` ou `clientSecret` retorna `client_secret_source_ambiguous`.
`oneTimeSecret` retorna uma string vazia quando a origem é uma referência; o
valor resolvido não volta ao consumidor. Segredos gerados continuam retornando
uma única vez. A referência é resolvida no momento da operação: mudanças futuras
no Vault exigem uma nova rotação ou criação, não sincronizam automaticamente.

A rotação substitui o segredo primário; uma credencial adicional preserva os
segredos existentes e mantém sua própria validade/revogação. A origem do segredo
primário é atualizada ao usar referência e removida quando ele é substituído por
um segredo gerado ou texto claro. As credenciais adicionais armazenam somente
hash e metadados de ciclo de vida; não alteram a origem do segredo primário.
Clientes gerenciados por manifesto continuam recusando essas mutações manuais.

### `clientSecret` em texto claro (obsoleto)

O campo `clientSecret` do `POST /api/clients`, da rotação e da criação de
credenciais adicionais continua aceito como adaptador
de compatibilidade, até `Management:ClientSecrets:PlaintextExpiresAtUtc`
(padrão `2027-04-30T00:00:00Z`):

- antes da data: aceito, com log de aviso e linha de auditoria
  `client_secret_plaintext_deprecated` (`operationOutcome=warning`, sem nome
  ou e-mail do operador e sem o segredo);
- a partir da data: `400 client_secret_plaintext_expired`, também auditado;
- `clientSecret` e `secretReference` juntos: `400 client_secret_source_ambiguous`.

Para achar quem ainda usa o adaptador: linhas com
`reasonCode = 'client_secret_plaintext_deprecated'`. O segredo gerado pelo
servidor no assistente, na rotação e na criação de credenciais não passa
por este adaptador. As operações de rotação/criação de credencial registram
o aviso com a capacidade `identity.clients.update`.
