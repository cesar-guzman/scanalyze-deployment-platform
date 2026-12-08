import json

import pytest
from jsonschema import Draft202012Validator

from bank_worker.bedrock import get_tool_config
from bank_worker.normalize import parse_and_normalize


def _normalize(fields):
    payload = json.dumps({"overallConfidence": 100, **fields})
    return parse_and_normalize(payload, "synthetic-fees", "test", "synthetic-model")["fees"]


def test_fees_can_be_omitted():
    assert _normalize({}) is None


@pytest.mark.parametrize("fees", [None, "", "  NULL  ", "N/A", " no aplica ", []])
def test_explicitly_absent_fees_stay_null(fees):
    assert _normalize({"fees": fees}) is None


@pytest.mark.parametrize(
    "fees",
    [{"totalFees": 0}, {"ivaOnFees": 12.5}, {"totalFees": 0, "ivaOnFees": 12.5}],
)
def test_fees_mapping_preserves_observed_amounts(fees):
    assert _normalize({"fees": fees}) == fees


@pytest.mark.parametrize("fees", [0, True, "12.50", "N/A 12.50", [12.5], [{"totalFees": 12.5}]])
def test_unrecognized_fees_shapes_fail_validation(fees):
    with pytest.raises(ValueError, match="Schema violation"):
        _normalize({"fees": fees})


def test_bedrock_tool_accepts_omitted_fees_or_a_mapping():
    schema = get_tool_config()["tools"][0]["toolSpec"]["inputSchema"]["json"]
    validator = Draft202012Validator(schema)
    payload = {"overallConfidence": 100}

    assert validator.is_valid(payload)
    assert validator.is_valid({**payload, "fees": {"totalFees": 0}})
    assert not validator.is_valid({**payload, "fees": []})
