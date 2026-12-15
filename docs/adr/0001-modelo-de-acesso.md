# ADR 0001: Modelo de acesso (perfis, funções e perfil ativo)

- **Status:** Aceito (uma hipótese pendente de validação, ver "Pendências")
- **Data:** 2026-12-14

## Contexto

O authsys cuida somente de autenticação e autorização, cujo modelo de
permissões é conhecido pelos futuros usuários administrativos: usuários recebem perfis, perfis
recebem funções, e o acesso é decidido pelo perfil escolhido na sessão.

## Decisão

1. **RBAC com perfis e funções**: `Usuário × Perfil` e `Perfil × Funções`.
2. **Autorização plana por função.** Opções e abas dentro de uma função são interface, não
   permissão. Granularidade fina, se necessária, virá por parâmetros booleanos da função.
3. **O catálogo de funções é declarado em código** e sincronizado com o banco (seed e subida).
   O administrador só libera e remove funções dos perfis; não cria funções.
4. **Perfil de sistema "Administrador do Sistema":** único (índice parcial), criado pela
   sincronização, nunca inativado, com funções imutáveis (sempre todas). Deve existir ao menos um
   usuário ativo com esse perfil. O primeiro administrador nasce por seed, que também repara.
5. **Perfil ativo na sessão:** escolhido no login (o padrão do usuário) e carregado no access
   token na claim `pid`. O token carrega apenas a _escolha_; **o que o perfil permite é lido do
   banco a cada requisição**, o que torna imediata a remoção de perfis e funções.
6. Usuário sem perfil ativo utilizável autentica, mas recebe `403 no_active_profile`.
7. **Perfis comuns:** criar e inativar. Nomes únicos sem distinção de caixa. Exclusão só sem
   vínculos (chave estrangeira `RESTRICT`).
8. **Cadastro de usuários é função administrativa.** O `/auth/register` público será removido.

## Consequências

- (+) Remoção de acesso imediata; modelo familiar aos administradores; regras estruturais
  garantidas pelo banco.
- (−) Uma consulta de permissão por requisição protegida (cache curto no futuro).
- (−) Funções removidas do catálogo ficam órfãs no banco.
- (−) A checagem do "último administrador" tem uma janela de corrida teórica; o seed repara.

## Fora do escopo

Setores (Usuário × Setor), relatórios (Perfil × Relatórios) e parâmetros de funções de outros
módulos. O padrão catálogo-em-código + liberação por perfil serve a eles quando existirem.

## Pendências

- Confirmar se funções e parâmetros valem para o **perfil escolhido no login** (hipótese
  adotada) ou para a soma de todos os perfis do usuário.
