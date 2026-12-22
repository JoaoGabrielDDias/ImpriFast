# ImpriFast 10

Aplicativo de etiquetas de vendedores para a Zebra ZQ521 com impressão Bluetooth em ZPL, uso local e sincronização manual opcional com MongoDB.

## Publicação

Importe o repositório na Vercel, usando a raiz, preset Other e sem comando de build. A pasta api contém uma função Node.js. Uma hospedagem apenas estática permite usar o modo local.

Defina as variáveis privadas do projeto na Vercel e faça um novo deploy.

| Variável | Valor |
|---|---|
| MONGODB_URI | URI do Atlas com usuário exclusivo e permissão readWrite apenas no banco imprifast |
| IMPRIFAST_ADMIN_KEY | Chave aleatória de administração com pelo menos 32 caracteres, sem espaços |
| IMPRIFAST_READ_KEY | Outra chave aleatória para baixar a equipe, com pelo menos 32 caracteres, sem espaços |

Gere cada chave separadamente com `openssl rand -hex 32` ou um gerenciador de senhas. Autorize no Atlas o acesso de rede do servidor de implantação. Não inclua chaves, backups ou dados pessoais no repositório. As chaves da API são diferentes do PIN local.

## Primeira carga

1. No aparelho do administrador, abra Ajustes e Área administrativa. Crie o PIN local.
2. Use Restaurar backup e escolha o JSON privado da equipe. Verifique os cadastros e o modelo.
3. Em Ajustes, insira a chave de administração em Sincronizar equipe e toque em Publicar equipe. O documento equipe é criado em imprifast.configuracoes.
4. Nos demais aparelhos, use a chave de leitura e Baixar equipe. Confirme a substituição dos cadastros e modelo locais.
5. Após cada alteração, publique novamente e baixe nos outros aparelhos. Se o banco já tiver uma versão mais nova, exporte suas mudanças antes de baixar e reaplicá-las.

## Limites

O navegador guarda dados do aparelho, inclusive histórico e uma cópia da equipe. Use dispositivos autorizados. O PIN local reduz alterações acidentais, mas a gravação no servidor exige a chave administrativa. O backup não contém as chaves. O histórico indica o envio Bluetooth, sem garantia de saída física. A instalação e a reconexão dependem do navegador e das permissões. Para uso offline, abra o site via HTTPS uma vez e aguarde o carregamento completo.
