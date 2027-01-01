# Rede Monitor

MVP em Python/Flask para monitorar equipamentos de uma rede autorizada. O sistema possui login, painel do cliente e área administrativa.

Repositório: <https://github.com/mourafuseti/redemonitor>

## Funcionalidades atuais

- Login com senha armazenada em hash e proteção CSRF nos formulários.
- Administrador cria contas de cliente.
- Administrador cadastra equipamentos manualmente e associa cada equipamento a um cliente.
- O tipo MikroTik está disponível no cadastro, edição, descoberta e mapa.
- Cada equipamento pode ter uma cor personalizada para separar grupos visualmente no mapa e painel.
- Cliente vê apenas os equipamentos vinculados à própria conta.
- Painel do cliente consulta ping com latência e testa TCP nas portas principais: 21, 22, 23, 25, 53, 80, 110, 143, 389, 443, 465, 587, 636, 135, 139, 445, 1433, 1900, 2179, 3306, 3389, 5432, 6379, 8080, 8443, 9100, 9200, 27017.
- Cada consulta do painel ou mapa registra um ponto de histórico no SQLite.
- Página de histórico por equipamento mostra gráficos locais de latência e estado online/offline.
- Monitoramento automático em segundo plano repete consultas em intervalo configurável.
- Alertas Telegram/e-mail por mudança de estado, com baseline inicial e anti-spam por transição.
- Dashboard de saúde com online/offline atual, uptime, média/pico de latência e críticos offline.
- Histórico por porta com último estado e percentual de disponibilidade.
- Tempo de indisponibilidade calculado a partir das transições registradas.
- Descoberta segura por sub-rede autorizada, com confirmação e limite de 256 endereços.
- 2FA TOTP com QR, confirmação no login e reset de senha por e-mail.
- Papéis admin, operator, viewer e client; múltiplos administradores com proteção do último admin.
- `/admin#staff-users` permite editar/excluir usuários administrativos e clientes; exclusão de cliente remove equipamentos associados.
- `## Equipamentos cadastrados` permite editar/excluir equipamentos, alterar tipo/cliente e remover histórico associado.
- Auditoria SQLite para login, logout, cadastros, mapa, papéis, 2FA e reset.
- Exportação CSV/JSON/PDF de equipamentos, estado, uptime e latência.
- Testes de segurança para CSRF, papéis, último admin, 2FA, reset e autorização.
- Fila RQ/Redis opcional com retry e múltiplos workers.
- Execução Waitress para Windows, health check e backup SQLite.
- Área administrativa mostra o mapa visual da rede.
- Página `/mapa` mostra somente a topologia em visualização separada.
- Página `/screenshots` mostra galeria PNG e captura todas as páginas selecionadas.
- `/admin/config` configura Telegram, SMTP/e-mail, scheduler e fila RQ/Redis persistidos no SQLite.
- `/admin/config` também edita o nome do sistema e envia o logo exibido no topo de todas as páginas.
- `/admin/sensors` cria sensores SNMP v2c/RouterOS com presets MikroTik, thresholds e dependências.
- NOC fullscreen com planta/upload, sensores arrastáveis e estados.
- Screenshots sensíveis são acessíveis somente por administrador autenticado.
- SMTP valida certificado/hostname; Redis remoto exige `rediss://` com senha.
- A configuração Telegram/SMTP é editada em `/admin/config`; token/senha em branco mantêm o valor atual.
- O botão “Capturar todas” pede a senha atual do administrador e envia essa senha somente ao processo Playwright.
- As 10 imagens PNG atuais estão versionadas em `static/screenshots/` para quem visualizar o GitHub.
- Cliente vê no `/mapa` somente os próprios equipamentos; administrador vê todos.
- `/mapa` possui botões `−` e `+` para ajustar o zoom, útil com muitos equipamentos.
- O mapa administrativo também possui botões `−` e `+`; o zoom é visual e não altera posições salvas.
- `/noc` oferece fullscreen com planta/upload, sensores arrastáveis e estados online/sensor.
- Os cartões dos equipamentos no `/admin/map` e `/mapa` usam 70% do tamanho base, 30% menores que o tamanho original.
- O mapa possui busca, filtro por cliente, ajustar à seleção, fullscreen, mini-mapa e agrupamento visual por cliente no `/mapa`.
- O zoom usa canvas físico rolável: o canvas ocupa toda a largura lateral, a grade permanece fixa, barras horizontais/verticais ficam disponíveis e o fundo vazio pode ser arrastado para panear.
- O administrador pode arrastar nós, salvar posições e criar/remover ligações manuais.
- A cor de uma ligação representa o estado ping dos dois equipamentos conectados; ela não testa a conexão direta entre eles.
- O tipo roteador usa uma ilustração SVG local.
- Equipamentos comuns aceitam somente IPs privados literais.
- O tipo Internet aceita somente `8.8.8.8` e `1.1.1.1`, consulta apenas ping e não testa portas.
- Cadastro via CSV/DHCP foi removido; os equipamentos são cadastrados manualmente pela área administrativa.

O monitoramento manual ocorre durante a consulta do painel e do mapa administrativo. Quando `py app.py` inicia, o scheduler automático começa imediatamente e repete a consulta em intervalos. Cada equipamento é consultado sequencialmente. O histórico guarda até 100 consultas por equipamento. Para redes maiores, o próximo passo é usar uma fila de tarefas distribuída.

## Administração de usuários e equipamentos

- `/admin#staff-users`: criar, editar e excluir usuários administrativos.
- Administrador pode criar admin, operador ou visualizador.
- Operador pode editar/excluir clientes e equipamentos.
- Visualizador acessa o mapa e consultas, mas não altera dados.
- Clientes possuem usuário/senha editáveis e podem ser excluídos.
- Excluir cliente remove também todos os equipamentos associados.
- `## Equipamentos cadastrados`: editar nome, endereço IP, tipo e cliente.
- Excluir equipamento remove histórico ping, histórico por porta, estado de alertas e ligações do mapa.
- Excluir usuário administrativo pede confirmação; o último admin e o usuário conectado são protegidos.
- Todas as alterações administrativas são registradas na auditoria.

## Páginas e navegação

- `/login`: entrada do sistema.
- `/dashboard`: painel do cliente com equipamentos associados, ping e portas.
- `/admin`: área administrativa com cadastro, mapa editável, equipamentos e status do scheduler.
- `/admin` redireciona para `/admin/map`.
- `/admin/map`: mapa administrativo editável.
- `/admin/register`: criar cliente/equipamento e descoberta segura.
- `/admin/users`: usuários administrativos e clientes.
- `/admin/inventory`: equipamentos cadastrados com editar/excluir.
- Links antigos `#staff-users`, `#admin-forms`, `#inventory` e `#network-map` são redirecionados para as páginas separadas.
- `/admin#staff-users`: usuários administrativos e clientes.
- `/admin#inventory`: equipamentos cadastrados com editar/excluir.
- `/mapa`: mapa separado somente para visualização.
- `/history/<host_id>`: histórico e gráficos de um equipamento autorizado.
- `/health`: dashboard de saúde da rede autorizado.

No painel do cliente, o link “Mapa separado” abre `/mapa`. Na área administrativa, o link “Mapa separado” também abre `/mapa`. A tabela de equipamentos possui links “Histórico” e os cartões do painel possuem “Ver histórico e gráficos”.

O menu administrativo usa páginas separadas. Ao clicar em Mapa, Cadastrar, Usuários ou Equipamentos, somente o conteúdo escolhido é exibido. `/admin` redireciona para `/admin/map`.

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

O banco SQLite padrão fica em `instance/netmon.sqlite`. A chave secreta acima é gerada a cada execução. Ao executar `run_prod.py`, a chave persistente é criada/recuperada em `instance/secret.key`; configure `NETMON_SECRET_KEY` para usar uma chave externa.

## Configuração opcional

- `NETMON_DATABASE`: caminho alternativo para o banco SQLite.
- `NETMON_COOKIE_SECURE=1`: ativa o cookie seguro; use somente com HTTPS.
- `NETMON_SECRET_KEY`: chave secreta usada para assinar sessões.
- `NETMON_ADMIN_USER`: usuário administrador criado na primeira execução.
- `NETMON_ADMIN_PASSWORD`: senha inicial do administrador, com pelo menos 12 caracteres.
- `NETMON_MONITOR_INTERVAL_SECONDS`: intervalo do scheduler automático; mínimo 5 segundos, padrão 60.
- `NETMON_SCHEDULER=1`: ativa o scheduler em uma fábrica WSGI. No `py app.py`, ele é ativado automaticamente.
- `NETMON_QUEUE=1`: envia ciclos do scheduler para a fila RQ.
- `NETMON_REDIS_URL`: URL Redis, padrão `redis://127.0.0.1:6379/0`.
- `NETMON_PROD_HOST`: host Waitress, padrão `127.0.0.1`.
- `NETMON_PROD_PORT`: porta Waitress, padrão `5000`.
- `NETMON_TELEGRAM_BOT_TOKEN`: token do bot Telegram.
- `NETMON_TELEGRAM_CHAT_ID`: chat ou grupo que recebe alertas Telegram.
- `NETMON_SMTP_HOST`: servidor SMTP.
- `NETMON_SMTP_PORT`: porta SMTP, padrão 587.
- `NETMON_SMTP_FROM`: remetente SMTP.
- `NETMON_SMTP_TO`: destinatário ou lista separada por vírgulas.
- `NETMON_SMTP_USER` / `NETMON_SMTP_PASSWORD`: autenticação SMTP opcional.
- `NETMON_SMTP_TLS=1`: ativa STARTTLS, padrão 1.
- `NETMON_SMTP_SSL=1`: usa SMTP SSL.

Para produção, use HTTPS, configure uma chave secreta persistente e execute a fábrica `app:create_app()` com um servidor WSGI apropriado. Não exponha o servidor de desenvolvimento do Flask à internet.

No Windows, execute Waitress:

```powershell
$env:NETMON_SCHEDULER = "1"
py run_prod.py
```

O endpoint `/healthz` responde `{"status":"ok"}` e pode ser usado por monitoramento/health check. Para HTTPS, coloque Waitress atrás de IIS/Caddy/Nginx com certificado TLS. Use `NETMON_COOKIE_SECURE=1` quando o navegador acessar por HTTPS.

Backup SQLite:

```powershell
py backup.py
```

Os backups ficam em `backups/`. Configure uma tarefa agendada do Windows para executar o backup regularmente.

Em produção WSGI com vários processos, ative `NETMON_SCHEDULER=1` em exatamente um processo para evitar consultas duplicadas. O scheduler usa uma thread dentro desse processo; reinicie o processo para parar o scheduler.

Para fila distribuída, execute Redis, defina `NETMON_QUEUE=1` e `NETMON_REDIS_URL`, e inicie workers RQ:

```powershell
rq worker -u redis://127.0.0.1:6379/0 rede-monitor
```

Inicie múltiplos workers para execução paralela. O job usa retry máximo de 3 vezes.

Faça verificações somente em equipamentos e redes para os quais você tem autorização.

## Testes

```powershell
py -m unittest discover -s tests
```
