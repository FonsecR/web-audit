"""Modelos de dados, pontuação e exportação para JSON / pentest-reporter."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from datetime import date
from typing import Any

SEVERITIES = ["Crítica", "Alta", "Média", "Baixa", "Informativa"]

SCORE_DEDUCTIONS = {
    "Crítica": 25,
    "Alta": 15,
    "Média": 8,
    "Baixa": 4,
    "Informativa": 0,
}


def grade_from_score(score: int) -> str:
    if score >= 95:
        return "A+"
    if score >= 85:
        return "A"
    if score >= 70:
        return "B"
    if score >= 55:
        return "C"
    if score >= 40:
        return "D"
    return "F"


@dataclass
class AuditFinding:
    id: str
    title: str
    severity: str
    cvss: float
    category: str
    cwe: str
    description: str
    impact: str
    evidence: str
    recommendation: str
    standards: list[str] = field(default_factory=list)
    effort: str = "Baixo"


@dataclass
class TLSInfo:
    enabled: bool
    protocol: str | None = None
    cipher: str | None = None
    issuer: str | None = None
    subject: str | None = None
    not_after: str | None = None
    days_left: int | None = None
    san_count: int = 0
    error: str | None = None


@dataclass
class AuditResult:
    target: str
    final_url: str
    status_code: int
    redirect_chain: list[str] = field(default_factory=list)
    tls: TLSInfo = field(default_factory=lambda: TLSInfo(enabled=False))
    stack: list[str] = field(default_factory=list)
    methods: list[str] = field(default_factory=list)
    surface: dict[str, int] = field(default_factory=dict)
    headers_present: list[str] = field(default_factory=list)
    headers_missing: list[str] = field(default_factory=list)
    findings: list[AuditFinding] = field(default_factory=list)

    @property
    def counts(self) -> dict[str, int]:
        out = {s: 0 for s in SEVERITIES}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    @property
    def score(self) -> int:
        penalty = sum(SCORE_DEDUCTIONS.get(f.severity, 0) for f in self.findings)
        return max(0, 100 - penalty)

    @property
    def grade(self) -> str:
        return grade_from_score(self.score)

    def sort_findings(self) -> None:
        self.findings.sort(key=lambda f: (SEVERITIES.index(f.severity), -f.cvss))

    def to_dict(self) -> dict[str, Any]:
        return {
            "target": self.target,
            "final_url": self.final_url,
            "status_code": self.status_code,
            "score": self.score,
            "grade": self.grade,
            "counts": self.counts,
            "redirect_chain": self.redirect_chain,
            "tls": asdict(self.tls),
            "stack": self.stack,
            "methods": self.methods,
            "surface": self.surface,
            "headers_present": self.headers_present,
            "headers_missing": self.headers_missing,
            "findings": [asdict(f) for f in self.findings],
        }

    def to_pentest_reporter_dict(self, client: str = "Alvo Auditado", author: str = "Renato Fonseca") -> dict[str, Any]:
        """Exporta no formato YAML/JSON compatível com o FonsecR/pentest-reporter."""
        today = date.today().strftime("%d/%m/%Y")
        return {
            "report": {
                "title": "Relatório de Auditoria de Postura Web",
                "client": client,
                "target": self.final_url,
                "test_type": "Auditoria de Postura Web & API (web-audit)",
                "date": today,
                "version": "1.0",
                "authors": [author],
                "classification": "CONFIDENCIAL",
                "compliance": ["OWASP Top 10:2021", "OWASP ASVS"],
                "scope": [self.final_url],
                "methodology": [
                    "Análise de cabeçalhos de segurança HTTP e políticas de navegador",
                    "Inspeção de TLS/SSL, protocolos e validade de certificado",
                    "Verificação de flags de segurança em cookies e política de CORS",
                    "Revisão de exposição de banners, métodos HTTP e arquivos públicos",
                ],
                "summary": (
                    f"A auditoria automatizada de postura em {self.final_url} obteve nota "
                    f"{self.grade} ({self.score}/100), com {len(self.findings)} achado(s) identificado(s). "
                    "Recomenda-se validar manualmente os itens apontados e aplicar as correções em ordem de criticidade."
                ),
            },
            "findings": [
                {
                    "id": f.id,
                    "title": f.title,
                    "severity": f.severity,
                    "cvss": f.cvss,
                    "category": f.category,
                    "cwe": f.cwe,
                    "effort": f.effort,
                    "standards": f.standards,
                    "affected": [self.final_url],
                    "description": f.description,
                    "impact": f.impact,
                    "evidence": [{"label": "Evidência coletada", "code": f.evidence}],
                    "recommendation": f.recommendation,
                    "status": "Aberto",
                }
                for f in self.findings
            ],
        }
