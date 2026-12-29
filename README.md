# Rede Monitor

MVP em Python/Flask para monitorar equipamentos de uma rede autorizada. O sistema possui login, painel do cliente e área administrativa.

Repositório: <https://github.com/mourafuseti/redemonitor>

## Funcionalidades atuais

- Login com senha armazenada em hash e proteção CSRF nos formulários.
- Administrador cria contas de cliente.
- Administrador cadastra equipamentos manualmente e associa cada equipamento a um cliente.
- Cliente vê apenas os equipamentos vinculados à própria conta.
- Painel do cliente consulta ping com latência e testa TCP nas portas 22, 53, 80, 443 e 3389.
- Cada consulta do painel ou mapa registra um ponto de histórico no SQLite.
- Página de histórico por equipamento mostra gráficos locais de latência e estado online/offline.
- Monitoramento automático em segundo plano repete consultas em intervalo configurável.
- Área administrativa mostra o mapa visual da rede.
- Página `/mapa` mostra somente a topologia em visualização separada.
- Cliente vê no `/mapa` somente os próprios equipamentos; administrador vê todos.
- `/mapa` possui botões `−` e `+` para ajustar o zoom, útil com muitos equipamentos.
- O mapa administrativo também possui botões `−` e `+`; o zoom é visual e não altera posições salvas.
- O administrador pode arrastar nós, salvar posições e criar/remover ligações manuais.
- A cor de uma ligação representa o estado ping dos dois equipamentos conectados; ela não testa a conexão direta entre eles.
- O tipo roteador usa uma ilustração SVG local.
- Equipamentos comuns aceitam somente IPs privados literais.
- O tipo Internet aceita somente `8.8.8.8` e `1.1.1.1`, consulta apenas ping e não testa portas.
- Cadastro via CSV/DHCP foi removido; os equipamentos são cadastrados manualmente pela área administrativa.

O monitoramento manual ocorre durante a consulta do painel e do mapa administrativo. Quando `py app.py` inicia, o scheduler automático começa imediatamente e repete a consulta em intervalos. Cada equipamento é consultado sequencialmente. O histórico guarda até 100 consultas por equipamento. Para redes maiores, o próximo passo é usar uma fila de tarefas distribuída.

## Páginas e navegação

- `/login`: entrada do sistema.
- `/dashboard`: painel do cliente com equipamentos associados, ping e portas.
- `/admin`: área administrativa com cadastro, mapa editável, equipamentos e status do scheduler.
- `/mapa`: mapa separado somente para visualização.
- `/history/<host_id>`: histórico e gráficos de um equipamento autorizado.

No painel do cliente, o link “Mapa separado” abre `/mapa`. Na área administrativa, o link “Mapa separado” também abre `/mapa`. A tabela de equipamentos possui links “Histórico” e os cartões do painel possuem “Ver histórico e gráficos”.

## Uso do mapa

- `/admin`: mapa editável. O administrador pode arrastar nós, salvar posições, adicionar/remover ligações e usar zoom.
- `/mapa`: mapa somente para visualização. Clientes veem apenas seus equipamentos; administradores veem todos.
- `−` e `+`: ajustam o zoom entre 70% e 200%, em passos de 10%.
- O zoom é visual e não altera as coordenadas salvas dos equipamentos.
- A área administrativa mantém `map.js` para edição; `/mapa` carrega somente `zoom.js`.

## Monitoramento automático

- `py app.py` ativa o scheduler automaticamente.
- O primeiro ciclo começa imediatamente ao iniciar o servidor.
- Depois, repete no intervalo definido por `NETMON_MONITOR_INTERVAL_SECONDS`.
- O intervalo padrão é 60 segundos; o mínimo permitido é 5 segundos.
- Cada ciclo consulta os equipamentos sequencialmente.
- Ping, estado online/offline e portas abertas são registrados no histórico.
- Erros individuais de um equipamento são registrados no log e não interrompem os demais.
- O histórico mantém as 100 consultas mais recentes por equipamento.

## Requisitos

- Windows com PowerShell.
- Python 3.10 ou superior.
- Dependência Python: Flask 3.x.

## Executar no Windows

No PowerShell, dentro da pasta do projeto:

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

$env:NETMON_SECRET_KEY = (py -c "import secrets; print(secrets.token_hex(32))")
$env:NETMON_ADMIN_USER = "admin"
$env:NETMON_ADMIN_PASSWORD = "troque-por-uma-senha-com-12-ou-mais-caracteres"

py app.py
```

Abra `http://127.0.0.1:5000/login`.

O administrador inicial é criado somente quando o banco ainda não contém um administrador. Depois disso, `NETMON_ADMIN_USER` e `NETMON_ADMIN_PASSWORD` não são necessários para iniciar o sistema.

O banco SQLite padrão fica em `instance/netmon.sqlite`. A chave secreta acima é gerada a cada execução; para produção, configure uma chave persistente.

## Configuração opcional

- `NETMON_DATABASE`: caminho alternativo para o banco SQLite.
- `NETMON_COOKIE_SECURE=1`: ativa o cookie seguro; use somente com HTTPS.
- `NETMON_SECRET_KEY`: chave secreta usada para assinar sessões.
- `NETMON_ADMIN_USER`: usuário administrador criado na primeira execução.
- `NETMON_ADMIN_PASSWORD`: senha inicial do administrador, com pelo menos 12 caracteres.
- `NETMON_MONITOR_INTERVAL_SECONDS`: intervalo do scheduler automático; mínimo 5 segundos, padrão 60.
- `NETMON_SCHEDULER=1`: ativa o scheduler em uma fábrica WSGI. No `py app.py`, ele é ativado automaticamente.

Para produção, use HTTPS, configure uma chave secreta persistente e execute a fábrica `app:create_app()` com um servidor WSGI apropriado. Não exponha o servidor de desenvolvimento do Flask à internet.

Em produção WSGI com vários processos, ative `NETMON_SCHEDULER=1` em exatamente um processo para evitar consultas duplicadas. O scheduler usa uma thread dentro desse processo; reinicie o processo para parar o scheduler.

Faça verificações somente em equipamentos e redes para os quais você tem autorização.

## Testes

```powershell
py -m unittest discover -s tests
```
