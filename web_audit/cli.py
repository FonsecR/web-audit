"""Interface de linha de comando do web-audit."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

import yaml

from . import __version__
from .models import SEVERITIES, AuditResult
from .scanner import run_audit

BANNER = r"""
 __      __   _       _             _ _ _
 \ \    / /__| |__   /_\  _  _ __| (_) |_
  \ \/\/ / -_) '_ \ / _ \| || / _` | |  _|
   \_/\_/\___|_.__//_/ \_\\_,_\__,_|_|\__|  v{v}
"""

ANSI = {
    "Crítica": "\033[1;38;2;255;46;99m",
    "Alta": "\033[1;38;2;255;140;66m",
    "Média": "\033[1;38;2;255;210;63m",
    "Baixa": "\033[1;38;2;61;220;151m",
    "Informativa": "\033[1;38;2;76;201;240m",
}
GRADE_ANSI = {
    "A+": "\033[1;38;2;61;220;151m",
    "A": "\033[1;38;2;61;220;151m",
    "B": "\033[1;38;2;76;201;240m",
    "C": "\033[1;38;2;255;210;63m",
    "D": "\033[1;38;2;255;140;66m",
    "F": "\033[1;38;2;255;46;99m",
}
RESET = "\033[0m"


def _c(text: str, code: str, enabled: bool) -> str:
    return f"{code}{text}{RESET}" if enabled else text


def _print_report(res: AuditResult, color: bool) -> None:
    print(f"[+] Alvo      : {res.final_url} (HTTP {res.status_code})")
    if res.redirect_chain:
        print(f"[+] Redirects : {' | '.join(res.redirect_chain)}")
    if res.tls.enabled:
        if res.tls.error:
            print(f"[!] TLS       : {res.tls.error}")
        else:
            exp = f"{res.tls.days_left}d restantes" if res.tls.days_left is not None else "—"
            print(f"[+] TLS       : {res.tls.protocol} · {res.tls.cipher} · {res.tls.issuer or '—'} ({exp})")
    if res.stack:
        print(f"[+] Stack     : {', '.join(res.stack)}")
    if res.methods:
        print(f"[+] Métodos   : {', '.join(res.methods)}")
    if res.surface:
        surf = ", ".join(f"{k} ({v})" for k, v in res.surface.items())
        print(f"[+] Superfície: {surf}")

    grade_str = _c(f"{res.grade} ({res.score}/100)", GRADE_ANSI[res.grade], color)
    print(f"[+] Postura   : {grade_str}")
    print(f"[+] Headers   : {len(res.headers_present)} presente(s) | {len(res.headers_missing)} ausente(s)")
    print()

    if not res.findings:
        print(_c("[✓] Nenhum problema de postura identificado!", ANSI["Baixa"], color))
        return

    print(f"Achados ({len(res.findings)}):")
    for f in res.findings:
        sev = _c(f"{f.severity:<11}", ANSI[f.severity], color)
        print(f"  [{f.id:<12}] {sev} {f.title} (CVSS {f.cvss:.1f})")


def main(argv: list[str] | None = None) -> int:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")

    parser = argparse.ArgumentParser(
        prog="web-audit",
        description="Auditoria não-invasiva de postura de segurança Web & API.",
    )
    parser.add_argument("target", help="URL ou domínio autorizado (ex.: https://app.exemplo.lab)")
    parser.add_argument("-t", "--timeout", type=float, default=10.0, help="timeout em segundos (padrão: 10)")
    parser.add_argument("-k", "--insecure", action="store_true", help="ignora erros de certificado (ambientes de lab)")
    parser.add_argument("--skip-surface", action="store_true", help="não verifica robots.txt / security.txt / openid")
    parser.add_argument("--json", metavar="ARQ", help="salva o resultado completo em JSON")
    parser.add_argument(
        "--export-yaml", metavar="ARQ",
        help="exporta achados em YAML pronto para o FonsecR/pentest-reporter",
    )
    parser.add_argument("--client", default="Alvo Auditado", help="nome do cliente para o YAML exportado")
    parser.add_argument("--author", default="Renato Fonseca", help="nome do responsável para o YAML exportado")
    parser.add_argument(
        "--fail-on", choices=[s.lower() for s in SEVERITIES], metavar="SEV",
        help="retorna código 2 se houver achado com severidade >= SEV (útil em CI/CD)",
    )
    parser.add_argument("-q", "--quiet", action="store_true", help="oculta o banner")
    parser.add_argument("-V", "--version", action="version", version=f"%(prog)s {__version__}")
    args = parser.parse_args(argv)

    color = sys.stdout.isatty()
    if not args.quiet:
        print(BANNER.format(v=__version__))

    try:
        res = run_audit(
            args.target,
            timeout=args.timeout,
            verify_ssl=not args.insecure,
            check_surface=not args.skip_surface,
        )
    except Exception as exc:
        print(f"[x] Falha ao auditar {args.target}: {exc}", file=sys.stderr)
        return 1

    _print_report(res, color)

    if args.json:
        p = Path(args.json)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(json.dumps(res.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
        print(f"\n[+] JSON salvo em {p.resolve()}")

    if args.export_yaml:
        p = Path(args.export_yaml)
        p.parent.mkdir(parents=True, exist_ok=True)
        data = res.to_pentest_reporter_dict(client=args.client, author=args.author)
        p.write_text(yaml.safe_dump(data, sort_keys=False, allow_unicode=True), encoding="utf-8")
        print(f"[+] YAML (pentest-reporter) salvo em {p.resolve()}")
        print(f"    Gere o relatório HTML: pentest-reporter {p} --theme light --open")

    if args.fail_on:
        limit = [s.lower() for s in SEVERITIES].index(args.fail_on)
        if any(SEVERITIES.index(f.severity) <= limit for f in res.findings):
            print(f"\n[!] Achados com severidade >= {args.fail_on} detectados.", file=sys.stderr)
            return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
