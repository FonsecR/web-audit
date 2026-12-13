# web-audit

Auditor não-invasivo de postura de segurança Web & API em Python. Verifica cabeçalhos HTTP, TLS/SSL, cookies, CORS, exposição de banners/stack, métodos HTTP e superfície pública, com nota de postura (`A+` até `F`) e exportação direta para o [`pentest-reporter`](https://github.com/FonsecR/pentest-reporter).

![Demonstração do web-audit](docs/demo.gif)
*Fluxo completo: auditoria em ambiente local → exportação YAML → geração do relatório HTML no `pentest-reporter` ([MP4](docs/demo.mp4)).*

## O que é verificado

| Módulo | Verificações |
| :--- | :--- |
| **Cabeçalhos HTTP** | `Strict-Transport-Security`, `Content-Security-Policy` (incluindo `unsafe-inline`/`unsafe-eval`), `X-Content-Type-Options`, `X-Frame-Options` / `frame-ancestors`, `Referrer-Policy`, `Permissions-Policy` |
| **TLS / SSL** | Versão negociada (alerta para TLS 1.0/1.1), cifra, emissor, SANs e validade do certificado |
| **Cookies** | Flags `Secure`, `HttpOnly` e `SameSite`, com severidade elevada para cookies de sessão (`session`, `token`, `auth`, `jwt`) |
| **CORS** | Reflexão de origem arbitrária com `Access-Control-Allow-Credentials: true` e configurações permissivas com `*` |
| **Stack & Banners** | Vazamento de versão em `Server`, `X-Powered-By`, `X-AspNet-Version` e `<meta name="generator">` |
| **Métodos & Redirects** | Cadeia de redirecionamento e métodos anunciados em `OPTIONS` (ex.: `TRACE`) |
| **Superfície pública** | `robots.txt`, `sitemap.xml`, `/.well-known/security.txt` (RFC 9116) e `/.well-known/openid-configuration` |

## Instalação

```bash
git clone https://github.com/FonsecR/web-audit.git
cd web-audit
pip install .
```

## Uso

```bash
web-audit https://app.exemplo.lab
```

Integrando com o `pentest-reporter` para gerar o relatório HTML:

```bash
web-audit https://app.exemplo.lab --client "ACME Lab" --export-yaml achados.yaml
pentest-reporter achados.yaml --theme light --open
```

### Principais opções

| Opção | Descrição |
| :--- | :--- |
| `-t, --timeout SEG` | Timeout por requisição em segundos (padrão: `10`) |
| `-k, --insecure` | Ignora erros de certificado (útil em labs internos) |
| `--skip-surface` | Pula checagem de `.well-known` e `robots.txt` |
| `--json ARQ` | Salva a saída completa em JSON |
| `--export-yaml ARQ` | Exporta YAML compatível com o `pentest-reporter` |
| `--client NOME` | Nome do cliente no YAML exportado |
| `--author NOME` | Nome do analista no YAML exportado |
| `--fail-on SEV` | Retorna exit code `2` se houver achado ≥ `SEV` (uso em CI/CD) |
| `-q, --quiet` | Oculta o banner |

## Testes

Todos os testes rodam offline contra um servidor HTTP local em Python:

```bash
pip install -e ".[dev]"
pytest -v
```

> Ferramenta de análise passiva/não-invasiva voltada exclusivamente para ambientes próprios ou autorizados.

## Licença

MIT — Renato Fonseca ([FonsecR](https://github.com/FonsecR)).
