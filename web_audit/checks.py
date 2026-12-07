"""Módulos de auditoria não-invasiva para aplicações Web e APIs."""

from __future__ import annotations

import re
import socket
import ssl
import urllib.error
import urllib.request
from datetime import datetime, timezone
from http.cookies import SimpleCookie
from urllib.parse import urljoin, urlparse

from .models import AuditFinding, TLSInfo

USER_AGENT = "web-audit/1.0 (defensive-security-posture-check)"

SECURITY_HEADERS = [
    (
        "Strict-Transport-Security", "HSTS", True, "Média", 5.3, "CWE-319",
        "Cabeçalho Strict-Transport-Security (HSTS) ausente",
        "Permite tentativas de downgrade de HTTPS para HTTP em redes não confiáveis.",
        "Adicionar Strict-Transport-Security: max-age=31536000; includeSubDomains.",
        ["OWASP A02:2021", "OWASP ASVS 14.4.5"],
    ),
    (
        "Content-Security-Policy", "CSP", False, "Média", 5.4, "CWE-693",
        "Cabeçalho Content-Security-Policy (CSP) ausente",
        "Reduz a defesa em profundidade contra ataques de Cross-Site Scripting (XSS) e injeção de recursos.",
        "Definir uma política CSP restritiva (começando em modo Content-Security-Policy-Report-Only).",
        ["OWASP A05:2021", "OWASP ASVS 14.4.3"],
    ),
    (
        "X-Content-Type-Options", "XCTO", False, "Baixa", 3.1, "CWE-693",
        "Cabeçalho X-Content-Type-Options ausente",
        "Navegadores podem interpretar respostas com MIME-sniffing indevido.",
        "Configurar X-Content-Type-Options: nosniff em todas as respostas.",
        ["OWASP A05:2021", "OWASP ASVS 14.4.4"],
    ),
    (
        "X-Frame-Options", "XFO", False, "Baixa", 3.5, "CWE-1021",
        "Proteção contra Clickjacking ausente (X-Frame-Options / frame-ancestors)",
        "A aplicação pode ser embutida em iframes externos para ataques de Clickjacking.",
        "Configurar X-Frame-Options: DENY (ou SAMEORIGIN) e frame-ancestors na CSP.",
        ["OWASP A05:2021", "OWASP ASVS 14.4.7"],
    ),
    (
        "Referrer-Policy", "RP", False, "Informativa", 0.0, "CWE-200",
        "Cabeçalho Referrer-Policy ausente",
        "URLs internas ou parâmetros sensíveis podem vazar no cabeçalho Referer para domínios externos.",
        "Configurar Referrer-Policy: strict-origin-when-cross-origin.",
        ["OWASP ASVS 14.4.6"],
    ),
    (
        "Permissions-Policy", "PP", False, "Informativa", 0.0, "CWE-693",
        "Cabeçalho Permissions-Policy ausente",
        "Recursos do navegador (câmera, microfone, geolocalização) não estão explicitamente restringidos.",
        "Definir Permissions-Policy desabilitando recursos não utilizados (ex.: geolocation=(), camera=()).",
        ["OWASP A05:2021"],
    ),
]

DISCLOSURE_HEADERS = ("Server", "X-Powered-By", "X-AspNet-Version", "X-AspNetMvc-Version", "X-Generator")

SURFACE_PATHS = [
    "/robots.txt",
    "/sitemap.xml",
    "/.well-known/security.txt",
    "/.well-known/openid-configuration",
]


def _make_ssl_context(verify_ssl: bool) -> ssl.SSLContext:
    ctx = ssl.create_default_context()
    if not verify_ssl:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    return ctx


def audit_headers(headers: dict[str, str], is_https: bool) -> tuple[list[str], list[str], list[AuditFinding]]:
    lower = {k.lower(): v for k, v in headers.items()}
    present, missing, findings = [], [], []
    csp = lower.get("content-security-policy", "")

    for name, code, https_only, sev, cvss, cwe, title, impact, reco, stds in SECURITY_HEADERS:
        if https_only and not is_https:
            continue
        if name == "X-Frame-Options" and "frame-ancestors" in csp.lower():
            present.append("frame-ancestors (CSP)")
            continue
        if name.lower() in lower:
            present.append(name)
        else:
            missing.append(name)
            findings.append(AuditFinding(
                id=f"HDR-{code}",
                title=title,
                severity=sev,
                cvss=cvss,
                category="Cabeçalhos de Segurança HTTP",
                cwe=cwe,
                description=f"A resposta HTTP não inclui o cabeçalho {name}.",
                impact=impact,
                evidence=f"Cabeçalho ausente na resposta: {name}",
                recommendation=reco,
                standards=stds,
            ))

    if csp and ("unsafe-inline" in csp.lower() or "unsafe-eval" in csp.lower()):
        findings.append(AuditFinding(
            id="HDR-CSP-WEAK",
            title="Content-Security-Policy permite diretivas permissivas (unsafe-inline / unsafe-eval)",
            severity="Baixa",
            cvss=3.7,
            category="Cabeçalhos de Segurança HTTP",
            cwe="CWE-693",
            description="A política CSP está presente, mas contém 'unsafe-inline' ou 'unsafe-eval'.",
            impact="Enfraquece a mitigação contra XSS caso exista algum ponto de injeção no front-end.",
            evidence=f"Content-Security-Policy: {csp[:220]}",
            recommendation="Substituir 'unsafe-inline'/'unsafe-eval' por nonces ou hashes criptográficos.",
            standards=["OWASP A05:2021", "OWASP ASVS 14.4.3"],
            effort="Médio",
        ))
    return present, missing, findings


def audit_disclosure_and_stack(headers: dict[str, str], body: str) -> tuple[list[str], list[AuditFinding]]:
    lower = {k.lower(): v for k, v in headers.items()}
    stack: list[str] = []
    leaks: list[str] = []

    for hdr in DISCLOSURE_HEADERS:
        val = lower.get(hdr.lower())
        if val:
            stack.append(f"{hdr}: {val}")
            if re.search(r"\d+\.\d+", val):
                leaks.append(f"{hdr}: {val}")

    meta = re.search(r'<meta[^>]+name=["\']generator["\'][^>]+content=["\']([^"\']+)', body, re.I)
    if meta:
        stack.append(f"Generator: {meta.group(1)}")
        if re.search(r"\d+\.\d+", meta.group(1)):
            leaks.append(f"meta generator: {meta.group(1)}")

    signatures = [
        ("Cloudflare", "cf-ray" in lower),
        ("Next.js", "__next_data__" in body.lower() or "x-nextjs" in "".join(lower)),
        ("WordPress", "wp-content" in body.lower()),
        ("ASP.NET", "x-aspnet-version" in lower or "__viewstate" in body.lower()),
    ]
    for tech, matched in signatures:
        if matched and tech not in stack:
            stack.append(tech)

    findings: list[AuditFinding] = []
    if leaks:
        findings.append(AuditFinding(
            id="INFO-BANNER",
            title="Exposição de versão de servidor/framework nos cabeçalhos",
            severity="Informativa",
            cvss=0.0,
            category="Divulgação de Informação",
            cwe="CWE-200",
            description="A resposta revela versões específicas de componentes de servidor ou framework.",
            impact="Facilita o mapeamento de CVEs conhecidas por um atacante durante o reconhecimento.",
            evidence="\n".join(leaks),
            recommendation="Ocultar versões em banners (ex.: server_tokens off no Nginx, remover X-Powered-By).",
            standards=["OWASP A05:2021"],
        ))
    return stack, findings


def audit_cookies(set_cookie_values: list[str], is_https: bool) -> list[AuditFinding]:
    findings: list[AuditFinding] = []
    for idx, raw in enumerate(set_cookie_values, 1):
        cookie = SimpleCookie()
        try:
            cookie.load(raw)
        except Exception:
            continue
        for name, morsel in cookie.items():
            missing_flags = []
            if is_https and not morsel["secure"]:
                missing_flags.append("Secure")
            if not morsel["httponly"]:
                missing_flags.append("HttpOnly")
            samesite = (morsel["samesite"] or "").strip()
            if not samesite:
                missing_flags.append("SameSite")

            if missing_flags:
                is_session = bool(re.search(r"sess|token|auth|jwt|sid", name, re.I))
                sev = "Média" if is_session else "Baixa"
                cvss = 5.3 if is_session else 3.1
                findings.append(AuditFinding(
                    id=f"CK-{idx:02d}",
                    title=f"Cookie '{name}' sem flags de segurança ({', '.join(missing_flags)})",
                    severity=sev,
                    cvss=cvss,
                    category="Gerenciamento de Sessão",
                    cwe="CWE-614",
                    description=f"O cookie '{name}' foi emitido sem os atributos: {', '.join(missing_flags)}.",
                    impact="Aumenta o risco de roubo de sessão via XSS, interceptação em texto claro ou CSRF.",
                    evidence=f"Set-Cookie: {name}=<redacted>; {raw.split(';', 1)[1].strip() if ';' in raw else ''}",
                    recommendation="Definir Secure, HttpOnly e SameSite=Lax (ou Strict) em cookies de sessão.",
                    standards=["OWASP A07:2021", "OWASP ASVS 3.4"],
                ))
    return findings


def audit_cors(url: str, timeout: float, verify_ssl: bool) -> list[AuditFinding]:
    probe_origin = "https://audit-origin-check.invalid"
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Origin": probe_origin})
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_make_ssl_context(verify_ssl)) as resp:
            acao = resp.headers.get("Access-Control-Allow-Origin", "")
            acac = resp.headers.get("Access-Control-Allow-Credentials", "").lower()
    except Exception:
        return []

    findings: list[AuditFinding] = []
    if acao == probe_origin and acac == "true":
        findings.append(AuditFinding(
            id="CORS-01",
            title="Política de CORS reflete origem arbitrária com credenciais habilitadas",
            severity="Alta",
            cvss=7.5,
            category="Configuração Incorreta de CORS",
            cwe="CWE-942",
            description="O servidor refletiu uma origem não confiável no cabeçalho Access-Control-Allow-Origin junto com Access-Control-Allow-Credentials: true.",
            impact="Permite que um site malicioso leia respostas autenticadas da API em nome de usuários logados.",
            evidence=f"Origin enviada: {probe_origin}\nAccess-Control-Allow-Origin: {acao}\nAccess-Control-Allow-Credentials: {acac}",
            recommendation="Validar o cabeçalho Origin contra uma allowlist estrita de domínios confiáveis.",
            standards=["OWASP A05:2021", "OWASP API8:2023"],
        ))
    elif acao == "*" and acac == "true":
        findings.append(AuditFinding(
            id="CORS-02",
            title="CORS configurado com wildcard (*) e Access-Control-Allow-Credentials: true",
            severity="Média",
            cvss=5.3,
            category="Configuração Incorreta de CORS",
            cwe="CWE-942",
            description="A resposta combina Access-Control-Allow-Origin: * com credenciais habilitadas.",
            impact="Indica configuração permissiva de controle de acesso cross-origin.",
            evidence=f"Access-Control-Allow-Origin: *\nAccess-Control-Allow-Credentials: {acac}",
            recommendation="Restringir Access-Control-Allow-Origin a origens explícitas quando credenciais forem necessárias.",
            standards=["OWASP A05:2021"],
        ))
    return findings


def audit_methods(url: str, timeout: float, verify_ssl: bool) -> tuple[list[str], list[AuditFinding]]:
    req = urllib.request.Request(url, method="OPTIONS", headers={"User-Agent": USER_AGENT})
    allow = ""
    try:
        with urllib.request.urlopen(req, timeout=timeout, context=_make_ssl_context(verify_ssl)) as resp:
            allow = resp.headers.get("Allow") or resp.headers.get("Access-Control-Allow-Methods") or ""
    except urllib.error.HTTPError as err:
        allow = err.headers.get("Allow", "") if err.headers else ""
    except Exception:
        return [], []

    methods = [m.strip().upper() for m in allow.split(",") if m.strip()]
    findings: list[AuditFinding] = []
    if "TRACE" in methods:
        findings.append(AuditFinding(
            id="HTTP-TRACE",
            title="Método HTTP TRACE habilitado",
            severity="Baixa",
            cvss=3.7,
            category="Configuração de Servidor HTTP",
            cwe="CWE-693",
            description="O servidor anuncia suporte ao método HTTP TRACE no cabeçalho Allow.",
            impact="Pode facilitar ataques de Cross-Site Tracing (XST) e exposição de cabeçalhos internos.",
            evidence=f"Allow: {', '.join(methods)}",
            recommendation="Desabilitar o método TRACE no servidor web ou proxy reverso.",
            standards=["OWASP A05:2021"],
        ))
    return methods, findings


def audit_tls(hostname: str, port: int, timeout: float) -> tuple[TLSInfo, list[AuditFinding]]:
    findings: list[AuditFinding] = []
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                proto = ssock.version()
                cipher_tuple = ssock.cipher()
                cipher = cipher_tuple[0] if cipher_tuple else None
                cert = ssock.getpeercert() or {}
    except ssl.SSLCertVerificationError as exc:
        info = TLSInfo(enabled=True, error=f"Certificado inválido: {exc.verify_message}")
        findings.append(AuditFinding(
            id="TLS-CERT",
            title="Certificado TLS inválido ou não confiável",
            severity="Alta",
            cvss=7.4,
            category="Criptografia & TLS",
            cwe="CWE-295",
            description=f"Falha na validação do certificado TLS: {exc.verify_message}.",
            impact="Clientes podem ficar suscetíveis a ataques Man-in-the-Middle (MitM).",
            evidence=str(exc),
            recommendation="Emitir e instalar certificado válido por autoridade certificadora confiável com cadeia completa.",
            standards=["OWASP A02:2021", "PCI DSS 4.2.1"],
        ))
        return info, findings
    except Exception as exc:
        return TLSInfo(enabled=False, error=str(exc)), findings

    issuer_dict = dict(x[0] for x in cert.get("issuer", []))
    subject_dict = dict(x[0] for x in cert.get("subject", []))
    not_after_str = cert.get("notAfter")
    days_left = None
    if not_after_str:
        dt = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
        days_left = (dt - datetime.now(timezone.utc)).days

    info = TLSInfo(
        enabled=True,
        protocol=proto,
        cipher=cipher,
        issuer=issuer_dict.get("organizationName") or issuer_dict.get("commonName"),
        subject=subject_dict.get("commonName"),
        not_after=not_after_str,
        days_left=days_left,
        san_count=len(cert.get("subjectAltName", [])),
    )

    if proto in ("TLSv1", "TLSv1.1", "SSLv3"):
        findings.append(AuditFinding(
            id="TLS-PROTO",
            title=f"Protocolo criptográfico obsoleto negociado ({proto})",
            severity="Alta",
            cvss=7.4,
            category="Criptografia & TLS",
            cwe="CWE-327",
            description=f"O servidor negociou o protocolo legado {proto}.",
            impact="Protocolos obsoletos possuem fraquezas criptográficas conhecidas e violam requisitos de conformidade.",
            evidence=f"Protocolo: {proto} | Cifra: {cipher}",
            recommendation="Desabilitar TLS 1.0/1.1 e exigir apenas TLS 1.2 e TLS 1.3.",
            standards=["OWASP A02:2021", "PCI DSS 4.2.1"],
        ))
    if days_left is not None and days_left < 30:
        sev = "Alta" if days_left < 0 else "Média"
        findings.append(AuditFinding(
            id="TLS-EXP",
            title="Certificado TLS expirado" if days_left < 0 else f"Certificado TLS expira em {days_left} dias",
            severity=sev,
            cvss=7.4 if days_left < 0 else 4.3,
            category="Criptografia & TLS",
            cwe="CWE-298",
            description=f"O certificado expira em {not_after_str} ({days_left} dias restantes).",
            impact="A expiração do certificado interrompe conexões seguras e gera alertas críticos aos usuários.",
            evidence=f"Subject: {info.subject} | NotAfter: {not_after_str}",
            recommendation="Renovar o certificado e automatizar a renovação (ex.: ACME / Let's Encrypt).",
            standards=["OWASP A02:2021"],
        ))
    return info, findings


def audit_surface(base_url: str, timeout: float, verify_ssl: bool) -> tuple[dict[str, int], list[AuditFinding]]:
    parsed = urlparse(base_url)
    root = f"{parsed.scheme}://{parsed.netloc}"
    found: dict[str, int] = {}
    ctx = _make_ssl_context(verify_ssl)

    for path in SURFACE_PATHS:
        target = urljoin(root, path)
        req = urllib.request.Request(target, headers={"User-Agent": USER_AGENT})
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=ctx) as resp:
                found[path] = resp.status
        except urllib.error.HTTPError as err:
            if err.code != 404:
                found[path] = err.code
        except Exception:
            continue

    findings: list[AuditFinding] = []
    if "/.well-known/security.txt" not in found:
        findings.append(AuditFinding(
            id="SURF-SECTXT",
            title="Arquivo /.well-known/security.txt não encontrado",
            severity="Informativa",
            cvss=0.0,
            category="Boas Práticas de Segurança",
            cwe="CWE-1059",
            description="O domínio não publica um arquivo security.txt (RFC 9116) com canal oficial para reporte de vulnerabilidades.",
            impact="Pesquisadores de segurança podem não encontrar um canal claro para divulgação responsável.",
            evidence="GET /.well-known/security.txt -> 404 Not Found",
            recommendation="Publicar /.well-known/security.txt conforme a RFC 9116 com contato de segurança e chave PGP.",
            standards=["RFC 9116"],
        ))
    return found, findings
