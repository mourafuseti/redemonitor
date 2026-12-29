# Rede Monitor

MVP em Python/Flask para acompanhar equipamentos de uma rede autorizada, com login, painel do cliente e área administrativa.

## O que já faz

- Login com senhas armazenadas em hash e proteção CSRF nos formulários.
- Administrador cadastra contas de cliente e associa equipamentos.
- O administrador monta um mapa visual com nós arrastáveis e ligações manuais entre equipamentos.
- O tipo roteador usa uma ilustração SVG local, sem dependência de imagem externa ou marca-d'água.
- Cliente vê somente os equipamentos vinculados à própria conta.
- Consulta ping (com latência) e testa conexões TCP nas portas 22, 53, 80, 443 e 3389 ao abrir/atualizar o painel.
- Equipamentos comuns aceitam somente IPs privados literais. A verificação de Internet é restrita a `8.8.8.8` e `1.1.1.1` e usa apenas ping, sem portas.

O monitoramento é feito durante a consulta do painel e do mapa administrativo, não em segundo plano. Cada equipamento é consultado sequencialmente. O mapa salva posições e ligações manuais; a cor de cada ligação resume o ping dos dois equipamentos e não mede a conexão diretamente. Para muitos equipamentos, o próximo passo é adicionar uma fila de tarefas e histórico de medições.

## Executar no Windows (PowerShell)

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
$env:NETMON_SECRET_KEY = (py -c "import secrets; print(secrets.token_hex(32))")
$env:NETMON_ADMIN_USER = "admin"
$env:NETMON_ADMIN_PASSWORD = "troque-por-uma-senha-com-12-ou-mais-caracteres"
py app.py
```

Abra `http://127.0.0.1:5000`. O administrador inicial só é criado quando o banco ainda não contém um administrador. O banco SQLite fica em `instance/netmon.sqlite`.

Para produção, use HTTPS, defina `NETMON_COOKIE_SECURE=1`, configure uma chave secreta persistente e execute a fábrica `app:create_app()` com um servidor WSGI apropriado. Não exponha o servidor de desenvolvimento do Flask à internet. Faça verificações somente em equipamentos e redes para os quais você tem autorização.

## Testes

```powershell
py -m unittest discover -s tests
```
