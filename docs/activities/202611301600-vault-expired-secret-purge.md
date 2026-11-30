# Remoção automática de segredos vencidos do Vault

## Decisão

Um segredo vencido nunca é decifrado. Até esta entrega, porém, o registro
ficava no banco por tempo indeterminado e só saía com **Remover**. O dono
aprovou uma carência de 90 dias após o vencimento. Nesse período o segredo
aparece como **Vencido** e ainda pode receber um novo valor. Ao fim da
carência, ele é apagado.

## Entrega

- `ManagementOptions.VaultExpiredSecretPurgeDays`
  (`Management:VaultExpiredSecretPurgeDays`) tem padrão 90; o valor 0 desliga
  a remoção.
- `ExpiredVaultSecretPurgeWorker` roda uma vez por dia em cada réplica e
  remove até 500 segredos por passagem. Ele alcança todos os contextos:
  global, pessoal, credenciais conectadas e clientes.
- `VaultBackedSecretStore.PurgeExpiredAsync` apaga cada linha repetindo a
  condição de vencimento. Um segredo que recebeu novo valor depois da
  varredura continua no banco. Uma linha já removida por outra réplica é
  ignorada. O cache de snapshots é invalidado para cada segredo apagado.
- Cada remoção gera um evento de auditoria com operador
  `system:vault-expired-secret-purge` e motivo `vault_secret_expired_purged`.
  O evento traz o nome, o contexto, a data de vencimento e a carência, nunca o
  valor, e fica guardado por 365 dias. Só a réplica que de fato apagou a linha
  registra o evento.

## Validação

- Teste de integração com Vault real em SQLite. A remoção alcança o segredo
  global vencido há 91 dias e o pessoal vencido há 120 dias. Ficam no banco o
  vencido há 89 dias e o segredo sem vencimento. A segunda passagem não remove
  nada, a auditoria não contém o valor e o valor 0 desliga a remoção.
- Suíte principal com 2.205 testes aprovados e 20 ignorados por dependerem de
  infraestrutura externa. Build Release com warnings tratados como erros.

## Limitações

- A tela não informa a data em que um segredo vencido será apagado.
- A publicação em produção não fez parte desta entrega.
