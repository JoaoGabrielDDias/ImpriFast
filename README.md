# ImpriFast 12

Aplicativo de etiquetas de vendedor com Zebra ZQ521, impressão local por Bluetooth e equipe compartilhada no MongoDB.

## Implantação

Use a raiz do projeto na Vercel com preset Other e função Node em api/equipe.js. Defina MONGODB_URI com uma conta exclusiva de leitura e escrita no banco imprifast. Permita a conexão da hospedagem no Atlas. Nenhuma credencial deve ir para o Git.

Para a primeira configuração, use uma das alternativas abaixo.

- Se já existe IMPRIFAST_ADMIN_KEY com pelo menos 32 caracteres, abra Ajustes → Área administrativa. Informe essa chave uma única vez e cadastre o PIN com seis dígitos.
- Para começar com um PIN definido pelo responsável na hospedagem, configure IMPRIFAST_ADMIN_PIN com seis dígitos antes do primeiro login e faça o deploy. Esse PIN tem prioridade na inicialização.

O PIN antigo de navegador não autentica no servidor. Depois da primeira configuração, altere o PIN dentro do admin. Alterar a variável de ambiente não substitui o PIN já gravado. A sessão é temporária e a troca de PIN invalida sessões anteriores.

## Operação

O indicador testa a API e o banco. Em Ajustes → Área administrativa → Cadastrar e gerenciar vendedores, salve o nome e a matrícula. A confirmação depende de gravação no servidor. Se o banco estiver vazio, o administrador pode compartilhar uma equipe local existente ou importar um backup privado.

Os nomes e as matrículas completos dos vendedores ativos são públicos na página e na API. A API de leitura é aberta. Não publique dados que devam permanecer restritos. O administrador pode desativar um vendedor. Isso não apaga históricos, backups ou cópias já baixadas.

A tela inicial consulta o servidor ao abrir, ao voltar ao aplicativo e a cada 15 segundos quando visível e disponível. Uma impressão ou janela aberta pode adiar a atualização. Sem conexão, o aparelho pode exibir os últimos dados locais. Favoritos, histórico e preferências Bluetooth ficam no navegador.

O modelo e o limite são compartilhados. Edições concorrentes são recusadas para evitar sobrescrever versões mais recentes. O documento equipe fica em imprifast.configuracoes. A mesma coleção guarda a credencial administrativa em documento separado. A coleção sessoes guarda sessões e contadores temporários. O histórico de impressão registra envios, sem confirmar a saída física.

## Impressoras e apresentação

O painel Minha impressora mostra os dispositivos autorizados que o navegador disponibiliza. Buscar Zebra usa filtros por serviço Bluetooth e prefixos de nome. Para impressoras com outro identificador, use Mostrar todos os dispositivos. A autorização de novos dispositivos é feita pelo navegador.

O painel consulta o serviço BLE de bateria quando disponível, com atualização manual e a cada minuto em primeiro plano se houver leitura. Cargas de até 20% geram um alerta. A ausência de dados não impede a impressão.

Em dezembro, os avatares recebem toucas e a abertura mostra a saudação de Natal. O contato do criador fica em Ajustes → Sobre o ImpriFast.
