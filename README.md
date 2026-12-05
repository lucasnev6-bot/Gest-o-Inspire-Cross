# Inspire Cross Gestão — Cloudflare Workers + D1

Código-fonte do painel administrativo da Inspire Cross. **A publicação ainda não foi concluída na Cloudflare.** O repositório está público: não coloque senhas, chaves, nomes de alunos reais ou backups nele.

## Funções disponíveis no código
- Login administrativo com cookie HttpOnly/Secure e assinatura HMAC.
- Alunos: cadastrar, buscar, editar, arquivar (exclusão lógica) e reativar.
- Planos: Adulto 1x R$100, 2x R$150, 3x R$199, 4x R$239; Kids 1x R$110, 2x R$220.
- Contabilização e pagamentos por competência (mês/ano), independentemente da situação geral da matrícula.
- Financeiro: faturamento bruto, recebido, repasse Maraci 30%, comissão Carlinhos 30% dos Kids vinculados, estágio e aulas extras.
- Diário de estágio, registros e exclusões; relatórios CSV, impressão/PDF e backup CSV.
- Importação de CSV do AppDeploy pelo painel privado.

## Antes de publicar
1. No Cloudflare, crie o banco D1 `inspire-cross-db`.
2. Copie o **database_id** desse banco e substitua `SUBSTITUA_PELO_DATABASE_ID` em `wrangler.toml`. Este ID não é secreto.
3. Em Workers & Pages, vincule este repositório. Configure o Worker com o arquivo de entrada `src/worker.js` e a pasta de assets `public`; `wrangler.toml` já contém o binding D1 `DB`.
4. Aplique as migrações com `npx wrangler d1 migrations apply inspire-cross-db --remote`.
5. Configure os segredos do Worker (via Cloudflare; **nunca** no GitHub): `ADMIN_EMAIL`, `ADMIN_PASSWORD` (senha longa e exclusiva) e `SESSION_SECRET` (chave aleatória de pelo menos 32 caracteres).
6. Publicar e testar login, cadastro, fechamento mensal, exclusão e reativação, backups e dados persistidos. **Não usar com dados reais antes de validar.**

## Migração
O repositório **não** contém os dados existentes no AppDeploy. Exporte o CSV do aplicativo antigo e importe no novo painel privado depois de validar login e banco D1. Não importe o mesmo CSV duas vezes: a importação atual não deduplica por nome.

**Novembro/2026:** Fran Campos (Franciely Aparecida Campos) e Fran Guerreiro (Franciele de Oliveira Guerreiro) não treinaram. Na importação do mês 2026-11, deixe marcada a opção para tirá-las apenas desse fechamento, sem apagar as matrículas.

## Limites da versão
O acesso individual do Coach Carlinhos, migração automática da base anterior, trilhas de auditoria e cobrança automatizada ainda não estão implementados. Esta versão usa um único login de administrador; ela não deve ser apresentada como sistema multiusuário.
