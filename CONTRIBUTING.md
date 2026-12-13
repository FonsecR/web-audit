# Guia de Contribuição

Obrigado por contribuir com o **web-audit**!

## Ambiente de Desenvolvimento

```bash
python -m venv .venv
source .venv/bin/activate  # No Windows: .venv\Scripts\activate
pip install -e ".[dev]"
pytest -v
```

## Princípios do Projeto

- **Auditoria Não-Invasiva:** Novos checks adicionados em `web_audit/checks.py` devem realizar apenas verificações passivas/seguras de postura (headers, TLS, CORS, cookies) sem payloads destrutivos.
- **Compatibilidade de Exportação:** Mantenha a compatibilidade de saída com o schema do `pentest-reporter` e inclua testes unitários em `tests/test_web_audit.py`.