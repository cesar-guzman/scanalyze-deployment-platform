import json

import pytest

from bank_worker import bedrock
from bank_worker.normalize import parse_and_normalize


@pytest.mark.parametrize("reported_confidence", [75, 95])
def test_bedrock_confidence_rubric_and_reported_score(monkeypatch, reported_confidence):
    statement = {
        "bank": {"name": "Synthetic Bank"},
        "account": {"holder": "Synthetic Holder", "currency": "MXN"},
        "statement": {"periodStart": "2026-01-01", "periodEnd": "2026-01-31"},
        "balances": {"opening": 0, "closing": 100, "totalCredits": 100, "totalDebits": 0},
        "transactions": [{"date": "2026-01-01", "amount": 100, "direction": "credit"}],
        "overallConfidence": reported_confidence,
    }
    ocr_text = (
        "Synthetic Bank | Monthly statement\n"
        "Account holder: Synthetic Holder | Currency: MXN\n"
        "Statement period: 2026-01-01 to 2026-01-31\n"
        "Opening balance: 0.00 | Closing balance: 100.00\n"
        "Total credits: 100.00 | Total debits: 0.00\n"
        "Transactions\n"
        "2026-01-01 | Deposit | Credit: 100.00 | Balance after: 100.00\n"
        "End of statement. Values are fictional for local testing."
    )

    def converse(**request):
        prompt = request["messages"][0]["content"][0]["text"]
        guidance, document = prompt.split("<<DOC>>\n")
        assert document == f"{ocr_text}\n</DOC>\n"
        assert "Una puntuación alta requiere que los campos clave visibles" in guidance
        assert "Un estado breve o con una sola transacción puede estar completo" in guidance
        assert "ausencia de campos opcionales como fees, CLABE o intereses" in guidance
        assert "OCR es ilegible, está truncado o contiene datos contradictorios" in guidance
        return {
            "output": {"message": {"content": [{"toolUse": {"input": statement}}]}},
            "metrics": {"latencyMs": 1},
            "stopReason": "tool_use",
        }

    monkeypatch.setattr(bedrock.bedrock_client, "converse", converse)
    raw, _ = bedrock.invoke_bedrock_bank_statement(
        "synthetic-confidence", ocr_text, "anthropic.claude-3-haiku-20240307-v1:0"
    )
    assert json.loads(raw)["overallConfidence"] == reported_confidence
    result = parse_and_normalize(
        raw, "synthetic-confidence", bedrock.PROMPT_VERSION, "synthetic-model",
        ocr_char_count=len(ocr_text),
    )
    assert result["overallConfidence"] == reported_confidence
    assert result["fees"] is None
    assert result["fieldConfidence"]["balanceReconciliation"]["valid"] is True
