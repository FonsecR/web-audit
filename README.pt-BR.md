<p align="center">
  <img src="https://capsule-render.vercel.app/api?type=rect&color=0:0a0d14,55:0284c7,100:3ddc97&height=140&text=web-audit&fontSize=46&fontColor=ffffff&fontAlign=50&fontAlignY=50" />
</p>

<p align="center">
  <b>Auditor tudo-em-um de postura de segurança Web & API.</b><br>
  Headers · TLS/SSL · Cookies · CORS · Stack · Métodos HTTP · Superfície · Exportação direta para <code>pentest-reporter</code>.
</p>

<p align="center">
  <img src="https://img.shields.io/badge/vers%C3%A3o-1.0.0-0284c7?style=flat-square" />
  <img src="https://img.shields.io/badge/python-3.9%2B-3776AB?style=flat-square&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/licen%C3%A7a-MIT-3ddc97?style=flat-square" />
  <img src="https://img.shields.io/badge/modo-n%C3%A3o--invasivo-7b2cbf?style=flat-square" />
</p>

<p align="center">
  <a href="README.md">🌐 English</a> · <b>🇧🇷 Português (PT-BR)</b>
</p>

<p align="center">
  <img src="docs/demo.gif" width="800" alt="Demonstração real: web-audit exportando para o pentest-reporter" /><br>
  <sub>Fluxo real: <code>web-audit</code> auditando ambiente de laboratório → exportando YAML → <code>pentest-reporter</code> gerando o relatório HTML (<a href="docs/demo.mp4">ver MP4 720p</a>)</sub>
</p>

---

## ✨ O que ele analisa

| Módulo | Verificações |
|---|---|
| **Cabeçalhos HTTP** | `Strict-Transport-Security`, `Content-Security-Policy` (incluindo `unsafe-inline`/`unsafe-eval`), `X-Content-Type-Options`, `X-Frame-Options` / `frame-ancestors`, `Referrer-Policy`, `Permissions-Policy` |
| **TLS / SSL** | Versão do protocolo (alerta para TLS 1.0/1.1), cifra negociada, emissor, SANs e dias restantes de validade do certificado |
| **Cookies** | Flags `Secure`, `HttpOnly` e `SameSite`, com severidade elevada para cookies de sessão (`session`, `token`, `auth`, `jwt`) |
| **CORS** | Identifica reflexão de origem arbitrária com `Access-Control-Allow-Credentials: true` e combinações permissivas com `*` |
| **Exposição & Stack** | Detecta vazamento de versão em `Server`, `X-Powered-By`, `X-AspNet-Version`, `<meta name="generator">` e assinaturas passivas |
| **Métodos & Redirects** | Mapeia cadeia de redirecionamento e verifica métodos anunciados via `OPTIONS` (ex.: `TRACE`) |
| **Superfície pública** | Verifica `robots.txt`, `sitemap.xml`, `/.well-known/security.txt` (RFC 9116) e `/.well-known/openid-configuration` |
| **Nota de postura** | Pontuação `0–100` e conceito de **`A+` até `F`** |

---

## 🔗 Integração com `pentest-reporter`

O `web-audit` exporta os achados com CVSS, CWE, padrões OWASP, evidências e recomendações já no formato do [**FonsecR/pentest-reporter**](https://github.com/FonsecR/pentest-reporter):

```bash
# 1. Audita o alvo autorizado e exporta o YAML
web-audit https://app.exemplo.lab --client "ACME Lab" --export-yaml achados.yaml

# 2. Gera o relatório HTML executivo (tema claro ou escuro)
pentest-reporter achados.yaml --theme light --open
```

---

## 🚀 Instalação

```bash
git clone https://github.com/FonsecR/web-audit.git
cd web-audit
pip install .
```

## ⚡ Uso

```bash
web-audit https://app.exemplo.lab
```

```text
 __      __   _       _             _ _ _
 \ \    / /__| |__   /_\  _  _ __| (_) |_
  \ \/\/ / -_) '_ \ / _ \| || / _` | |  _|
   \_/\_/\___|_.__//_/ \_\\_,_\__,_|_|\__|  v1.0.0

[+] Alvo      : https://app.exemplo.lab (HTTP 200)
[+] TLS       : TLSv1.3 · TLS_AES_256_GCM_SHA384 · Let's Encrypt (64d restantes)
[+] Stack     : Server: nginx/1.18.0
[+] Métodos   : GET, POST, OPTIONS
[+] Superfície: /robots.txt (200)
[+] Postura   : C (67/100)
[+] Headers   : 3 presente(s) | 3 ausente(s)

Achados (4):
  [HDR-CSP     ] Média       Cabeçalho Content-Security-Policy (CSP) ausente (CVSS 5.4)
  [CK-01       ] Média       Cookie 'session_id' sem flags de segurança (HttpOnly, SameSite) (CVSS 5.3)
  [INFO-BANNER ] Informativa Exposição de versão de servidor/framework nos cabeçalhos (CVSS 0.0)
  [SURF-SECTXT ] Informativa Arquivo /.well-known/security.txt não encontrado (CVSS 0.0)
```

| Opção | Descrição |
|---|---|
| `-t, --timeout SEG` | Timeout por requisição em segundos (padrão: `10`) |
| `-k, --insecure` | Ignora erros de certificado (ambientes de laboratório) |
| `--skip-surface` | Pula verificação de arquivos `.well-known` / `robots.txt` |
| `--json ARQ` | Salva o resultado completo em JSON |
| `--export-yaml ARQ` | Exporta YAML pronto para o `pentest-reporter` |
| `--client NOME` | Nome do cliente no YAML exportado |
| `--author NOME` | Nome do responsável no YAML exportado |
| `--fail-on SEV` | Sai com código `2` se houver achado ≥ `SEV` (ideal para CI/CD) |
| `-q, --quiet` | Oculta o banner |

## 🧪 Testes

Todos os testes rodam offline contra um servidor HTTP de laboratório local:

```bash
pip install pytest
pytest -v
```

## ⚠️ Aviso

Ferramenta de **auditoria defensiva e análise de postura** voltada exclusivamente para **ambientes próprios ou autorizados**. Não executa exploração, fuzzing nem ataques de força bruta.

---

<p align="center">Feito por <a href="https://github.com/FonsecR">Renato Fonseca</a> · Offensive Security & AppSec</p>
