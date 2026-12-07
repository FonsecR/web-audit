"""Orquestrador principal da auditoria de postura Web & API."""

from __future__ import annotations

import urllib.error
import urllib.request
from urllib.parse import urlparse

from .checks import (
    USER_AGENT,
    _make_ssl_context,
    audit_cookies,
    audit_cors,
    audit_disclosure_and_stack,
    audit_headers,
    audit_methods,
    audit_surface,
    audit_tls,
)
from .models import AuditFinding, AuditResult, TLSInfo


class _RedirectTracker(urllib.request.HTTPRedirectHandler):
    def __init__(self) -> None:
        self.chain: list[str] = []

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        self.chain.append(f"{code} -> {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def normalize_url(raw: str) -> str:
    raw = raw.strip()
    if not raw.startswith(("http://", "https://")):
        raw = "https://" + raw
    return raw


def run_audit(
    target: str,
    timeout: float = 10.0,
    verify_ssl: bool = True,
    check_surface: bool = True,
) -> AuditResult:
    url = normalize_url(target)
    tracker = _RedirectTracker()
    opener = urllib.request.build_opener(
        tracker,
        urllib.request.HTTPSHandler(context=_make_ssl_context(verify_ssl)),
    )
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})

    try:
        with opener.open(req, timeout=timeout) as resp:
            status_code = resp.status
            final_url = resp.geturl()
            headers_msg = resp.headers
            body = resp.read(65536).decode("utf-8", errors="replace")
    except urllib.error.HTTPError as err:
        status_code = err.code
        final_url = err.geturl()
        headers_msg = err.headers
        body = err.read(65536).decode("utf-8", errors="replace") if err.fp else ""

    headers_dict = dict(headers_msg.items()) if headers_msg else {}
    set_cookies = headers_msg.get_all("Set-Cookie") or [] if headers_msg else []
    parsed = urlparse(final_url)
    is_https = parsed.scheme == "https"

    result = AuditResult(
        target=url,
        final_url=final_url,
        status_code=status_code,
        redirect_chain=tracker.chain,
    )

    if not is_https:
        result.findings.append(AuditFinding(
            id="TLS-NONE",
            title="Aplicação servida sem criptografia HTTPS",
            severity="Alta",
            cvss=7.4,
            category="Criptografia & TLS",
            cwe="CWE-319",
            description="A URL final respondeu via HTTP em texto claro, sem redirecionamento para HTTPS.",
            impact="Credenciais, cookies de sessão e dados trafegados podem ser interceptados na rede.",
            evidence=f"URL final: {final_url} (HTTP {status_code})",
            recommendation="Habilitar HTTPS com certificado válido e redirecionar todo tráfego HTTP (301) para HTTPS.",
            standards=["OWASP A02:2021", "PCI DSS 4.2.1"],
        ))
    else:
        port = parsed.port or 443
        tls_info, tls_findings = audit_tls(parsed.hostname or "", port, timeout)
        result.tls = tls_info
        result.findings.extend(tls_findings)

    present, missing, hdr_findings = audit_headers(headers_dict, is_https)
    result.headers_present = present
    result.headers_missing = missing
    result.findings.extend(hdr_findings)

    stack, info_findings = audit_disclosure_and_stack(headers_dict, body)
    result.stack = stack
    result.findings.extend(info_findings)

    result.findings.extend(audit_cookies(set_cookies, is_https))
    result.findings.extend(audit_cors(final_url, timeout, verify_ssl))

    methods, method_findings = audit_methods(final_url, timeout, verify_ssl)
    result.methods = methods
    result.findings.extend(method_findings)

    if check_surface:
        surface, surf_findings = audit_surface(final_url, timeout, verify_ssl)
        result.surface = surface
        result.findings.extend(surf_findings)

    result.sort_findings()
    return result
