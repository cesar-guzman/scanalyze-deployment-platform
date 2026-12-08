import json
from io import BytesIO
from types import SimpleNamespace
from unittest.mock import patch

import pytest
from botocore.exceptions import ClientError
from botocore.stub import ANY, Stubber

from bank_worker import s3 as bank_s3
from bank_worker.processors import extract
from bank_worker.processors.extract import chunk_text, process_bank_extract_message
from test_gug89_async_ownership import (
    CHECKPOINT_ID,
    _artifact_kwargs,
    _authorized_record,
    _config_value,
    _message,
    _structured_key,
    _writing_record,
)

def test_chunk_text_splits_correctly():
    text = "Line 1\nLine 2\nLine 3\nLine 4\nLine 5"
    
    # Chunk size of 15 should split:
    # "Line 1\nLine 2" (13 chars)
    # "Line 3\nLine 4" (13 chars)
    # "Line 5" (6 chars)
    
    chunks = list(chunk_text(text, chunk_size=15))
    
    assert len(chunks) == 3
    assert chunks[0] == "Line 1\nLine 2"
    assert chunks[1] == "Line 3\nLine 4"
    assert chunks[2] == "Line 5"

def test_chunk_text_single_large_chunk():
    text = "Line 1\nLine 2\nLine 3"
    
    # Chunk size of 100 should keep everything together
    chunks = list(chunk_text(text, chunk_size=100))
    
    assert len(chunks) == 1
    assert chunks[0] == "Line 1\nLine 2\nLine 3"

def test_chunk_text_empty_string():
    text = ""
    chunks = list(chunk_text(text, chunk_size=10))
    assert len(chunks) == 0

def test_chunk_text_long_line_no_newlines():
    # If a single line is longer than chunk_size, it is currently chunked at exactly chunk_size
    text = "ThisIsAVeryLongLineWithoutAnyNewlines"
    chunks = list(chunk_text(text, chunk_size=10))
    
    assert len(chunks) == 4
    assert chunks[0] == "ThisIsAVer"
    assert chunks[1] == "yLongLineW"
    assert chunks[2] == "ithoutAnyN"
    assert chunks[3] == "ewlines"


@pytest.fixture
def structured_extract():
    with (
        patch.object(extract.config, "get", side_effect=_config_value),
        patch.object(extract, "require_authorized_document") as authorize,
        patch.object(extract, "reserve_structured_artifact") as reserve,
        patch.object(extract, "get_ocr_text", return_value=("synthetic text", {})),
        patch.object(
            extract,
            "invoke_bedrock_bank_statement",
            return_value=("{}", {"inputTokens": 1, "stopReason": "end_turn"}),
        ) as bedrock,
        patch.object(extract, "parse_and_normalize", return_value={"model": {}, "transactions": []}),
        patch.object(extract, "update_document_status") as finalize,
        patch.object(extract.sqs_client, "send_message", return_value={"MessageId": "validate-message"}) as send,
    ):
        yield SimpleNamespace(
            authorize=authorize, reserve=reserve, bedrock=bedrock, finalize=finalize, send=send
        )


@pytest.mark.parametrize("existing_checkpoint", [False, True], ids=["fresh", "reserved"])
@pytest.mark.parametrize("readback_allowed", [True, False], ids=["absent", "denied"])
def test_ambiguous_head_requires_conditional_write_and_readback(
    structured_extract, existing_checkpoint, readback_allowed
):
    structured_extract.authorize.return_value = (
        _writing_record() if existing_checkpoint
        else _authorized_record("OCR_COMPLETED", include_structured=False)
    )
    locator = {"Bucket": "structured-trusted", "Key": _structured_key()}
    real_put = bank_s3.s3_client.put_object
    with Stubber(bank_s3.s3_client) as stub:
        stub.add_client_error("head_object", service_error_code="403", http_status_code=403, expected_params=locator)
        stub.add_response(
            "put_object", {},
            {**locator, "Body": ANY, "Metadata": ANY, "ContentType": "application/json", "IfNoneMatch": "*"},
        )

        def put_and_queue_readback(**params):
            response = real_put(**params)
            if readback_allowed:
                stub.add_response(
                    "get_object",
                    {"Body": BytesIO(params["Body"]), "Metadata": params["Metadata"]},
                    locator,
                )
            else:
                stub.add_client_error(
                    "get_object", service_error_code="AccessDenied", http_status_code=403, expected_params=locator
                )
            return response

        with patch.object(bank_s3.s3_client, "put_object", side_effect=put_and_queue_readback):
            if readback_allowed:
                assert process_bank_extract_message(json.dumps(_message()), "r", "q") is True
            else:
                with pytest.raises(ClientError) as caught:
                    process_bank_extract_message(json.dumps(_message()), "r", "q")
                assert caught.value.operation_name == "GetObject"
                assert caught.value.response["Error"]["Code"] == "AccessDenied"
        stub.assert_no_pending_responses()

    assert structured_extract.reserve.call_count == (0 if existing_checkpoint else 1)
    assert structured_extract.finalize.call_count == int(readback_allowed)
    assert structured_extract.send.call_count == int(readback_allowed)


def test_redelivery_recovers_existing_artifact_without_reextracting(structured_extract):
    structured_extract.authorize.return_value = _writing_record()
    locator = {"Bucket": "structured-trusted", "Key": _structured_key()}
    body = bank_s3._structured_body({"documentId": "doc-123"})
    digest = bank_s3.hashlib.sha256(body).hexdigest()
    metadata = bank_s3._structured_metadata(**_artifact_kwargs(), content_sha256=digest)
    with Stubber(bank_s3.s3_client) as stub:
        stub.add_response("head_object", {}, locator)
        stub.add_response("get_object", {"Body": BytesIO(body), "Metadata": metadata}, locator)
        assert process_bank_extract_message(json.dumps(_message()), "r", "q") is True
        stub.assert_no_pending_responses()

    structured_extract.reserve.assert_not_called()
    structured_extract.bedrock.assert_not_called()
    assert structured_extract.finalize.call_args.kwargs["checkpoint_id"] == CHECKPOINT_ID
    assert structured_extract.finalize.call_args.kwargs["content_sha256"] == digest
    structured_extract.send.assert_called_once()


def test_later_chunk_keeps_fees_after_an_earlier_chunk_without_fees(structured_extract):
    structured_extract.authorize.return_value = _authorized_record(
        "OCR_COMPLETED", include_structured=False
    )
    later_fees = {"totalFees": 12.5, "ivaOnFees": 0}
    chunks = [
        {"model": {}, "transactions": [], "fees": None},
        {"model": {}, "transactions": [], "fees": later_fees},
    ]
    with (
        patch.object(extract, "chunk_text", return_value=["first", "second"]),
        patch.object(extract, "parse_and_normalize", side_effect=chunks),
        patch.object(extract, "is_already_extracted", return_value=False),
        patch.object(extract, "save_structured_artifact", return_value=(True, "a" * 64)) as save,
    ):
        assert process_bank_extract_message(json.dumps(_message()), "r", "q") is True

    assert save.call_args.args[2]["fees"] == later_fees
