# Vault global com os componentes do Vault pessoal

## Entrega

A aba **Segredos globais** de **Gestão do Vault** agora usa a mesma tela do
Vault pessoal: busca, filtros por tipo, lista à esquerda e detalhe à direita,
com **Visualizar segredo**. O formulário **Criar ou rotacionar** abre por
**Adicionar segredo** e por **Substituir valor** no menu do item. A remoção pede
confirmação no próprio detalhe. O detalhe mostra a última atualização, o autor
e o vencimento, quando houver.

Os componentes compartilhados ficam em
`src/ui/Sufficit.Identity.UI.Vault/Components/Secrets/`:

- `VaultSecretInventory` — cartão com busca, filtros e lista;
- `VaultSecretDetail` — painel do item selecionado, menu e máscara do valor;
- `VaultSecretReveal` — diálogo de visualização com o parâmetro `Scope`
  (antigo `PersonalSecretReveal`);
- `VaultSecretBrowser` — estado de busca, filtro e seleção da página;
- `VaultSecretKinds` — tipo, ícone e cor inferidos do último segmento do nome.

A aba global saiu de `AdminVault.razor` para `AdminGlobalVault.razor`. As
classes CSS da lista passaram de `vault-personal-*` para `vault-secrets-*`.

## Segurança

`POST /vault/reveal` aceita o campo `scope=global`. Antes de consumir o código
do autenticador, o endpoint exige a política `AdminResolve`, que corresponde à
permissão `identity.secrets.resolve`. Sem ela, a resposta é `Forbidden`. A
leitura usa `IVaultSecretsManagementService.ResolveAsync` com o contexto
`global`. O guard repete a verificação de permissão e de namespace e cada
leitura fica registrada na auditoria, como nas vias da API e do MCP. Segredo
vencido responde `Expired`.

A confirmação TOTP continua igual: vale 15 minutos na mesma sessão e serve para
os dois escopos, porque o cookie e a prova são da mesma pessoa e sessão. O
escopo pessoal nunca lê o namespace global. Quem tem apenas
`identity.secrets.read` vê os metadados sem o botão de visualização. Sem
`identity.secrets.manage`, o detalhe não mostra o menu de substituir e remover.
O aviso da página passou a dizer que os valores ficam ocultos até o código do
autenticador.

## Validação

- Build Release da solução com warnings tratados como erros, restore em modo
  bloqueado e pacote publicado do Sufficit.Blazor.UI
  (`-p:SufficitUseLocalSui=false`).
- Suíte principal com 2.195 testes aprovados e 20 ignorados por dependerem de
  infraestrutura externa. Dois testes novos de integração cobrem a recusa sem
  `identity.secrets.resolve` antes do código, o desafio, a leitura global
  após TOTP, os casos `Expired` e `NotFound` e o isolamento do escopo pessoal.
  O teste de composição confirma que as duas telas usam os mesmos componentes.
- Chromium local com host temporário e dados fictícios em 1.440 e 390 pixels.
  Foram verificados a lista global, a busca, o detalhe com autor, o desafio
  TOTP, a exibição do valor global e o reaproveitamento da autorização no
  Vault pessoal.

## Copiar valor

Depois da visualização, o diálogo mostra **Copiar**. O botão grava na área de
transferência o valor exato recebido do servidor. Ele não depende de uma
seleção manual, que costuma incluir espaços ou quebras de linha. O rótulo passa
a **Copiado** por 2 segundos e o leitor de tela recebe o mesmo aviso. Se o
navegador recusar a cópia, o rótulo pede seleção manual. O botão fica oculto
durante o desafio e some quando o valor é limpo ao fechar ou expirar. A
validação foi feita no Chromium local, com leitura da área de transferência.
A suíte passou com 2.201 testes aprovados.

## Indicação de vencimento

O componente `VaultExpirationBadge` usa a mesma regra de
`VaultSecretExpiration.GetStatus`. Um item vencido mostra o chip vermelho
**Vencido**. Um item que vence nos próximos 7 dias mostra o chip âmbar
**Vence em breve**. Os chips aparecem na lista e no detalhe dos segredos
globais, nas **Credenciais conectadas** do Vault pessoal e nas credenciais
conectadas do Vault de usuário em **Gestão do Vault**. No detalhe, a data passa
de **Vence** para **Venceu** quando o prazo já passou. Segredos pessoais não
têm vencimento no modelo atual, só valor, e por isso não recebem o chip. A
validação foi feita no Chromium local em 1.440 e 390 pixels, com um item
vencido e outro perto de vencer. A suíte passou com 2.201 testes aprovados.

## Limitações

- O host temporário não carregava o CSS do servidor. A barra de reconexão
  apareceu no rodapé das capturas e a interface ficou em inglês. Isso não
  ocorre no host real.
- Não houve teste em produção de uma visualização autenticada com TOTP. A
  validação autenticada usou dados fictícios no ambiente local.

## Publicação em produção

Em 30/11/2026, por volta de 14:35 (-03), a revisão
`cad7e901144890204eefbc66906aa6101a50d7b4` foi publicada nos nós eveo-apps,
apoint-apps e castrum-apps, um de cada vez. A produção anterior estava em
`dd419f3b`, e esse intervalo não traz migração. O pacote foi gerado com
`git archive`, pacote publicado do SUI e restore em modo bloqueado.

Em cada nó foram verificados a versão `+cad7e901`, os quatro appsettings e
os três certificados preservados, e nenhum arquivo ilegível em `wwwroot`.
`/health/ready` respondeu Healthy, `/account/login` e o JavaScript do Vault
responderam 200 e o journal não registrou erros. No endereço público, saúde,
prontidão, descoberta OIDC e login responderam HTTP 200. O `vault-entry.js`
servido coincide byte a byte com o do repositório. O POST de `/vault/reveal`
sem sessão redireciona para o login. A página de login abriu no Chromium sem
erros no console.

Em 30/11/2026, por volta de 15:05 (-03), o botão **Copiar** foi publicado com
a revisão `0be5c0ab15b8951eda1e33d9a574b197422180a8` nos três nós, um de cada
vez, pelo mesmo procedimento e sem migração. Cada nó passou nas mesmas
verificações. No endereço público, saúde, descoberta OIDC e login responderam
HTTP 200. O `vault-entry.js` servido coincide com o do repositório e o login
abriu no Chromium sem erros no console.

A indicação de vencimento foi publicada nos três nós em 30/11/2026, por volta
de 15:35 (-03), com a revisão `42434824d9db1cbcd390a03425b56cdc975eacac`. O
procedimento e as verificações foram os mesmos, sem migração. O `vault.css`
servido coincide com o do repositório e o login abriu no Chromium sem erros
no console.
