# Rede Monitor

MVP em Python/Flask para monitorar equipamentos de uma rede autorizada. O sistema possui login, painel do cliente e área administrativa.

Repositório: <https://github.com/mourafuseti/redemonitor>

## Funcionalidades atuais

- Login com senha armazenada em hash e proteção CSRF nos formulários.
- Administrador cria contas de cliente.
- Administrador cadastra equipamentos manualmente e associa cada equipamento a um cliente.
- Cliente vê apenas os equipamentos vinculados à própria conta.
- Painel do cliente consulta ping com latência e testa TCP nas portas 22, 53, 80, 443 e 3389.
- Área administrativa mostra o mapa visual da rede.
- O administrador pode arrastar nós, salvar posições e criar/remover ligações manuais.
- A cor de uma ligação representa o estado ping dos dois equipamentos conectados; ela não testa a conexão direta entre eles.
- O tipo roteador usa uma ilustração SVG local.
- Equipamentos comuns aceitam somente IPs privados literais.
- O tipo Internet aceita somente `8.8.8.8` e `1.1.1.1`, consulta apenas ping e não testa portas.
- Cadastro via CSV/DHCP foi removido; os equipamentos são cadastrados manualmente pela área administrativa.

O monitoramento ocorre durante a consulta do painel e do mapa administrativo, não em segundo plano. Cada equipamento é consultado sequencialmente. Para redes maiores, o próximo passo é usar uma fila de tarefas e guardar histórico de medições.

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

Para produção, use HTTPS, configure uma chave secreta persistente e execute a fábrica `app:create_app()` com um servidor WSGI apropriado. Não exponha o servidor de desenvolvimento do Flask à internet.

Faça verificações somente em equipamentos e redes para os quais você tem autorização.

## Testes

```powershell
py -m unittest discover -s tests
```
