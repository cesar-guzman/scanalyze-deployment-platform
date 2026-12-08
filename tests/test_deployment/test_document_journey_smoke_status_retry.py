import pytest

from tests.test_deployment.test_document_journey_smoke import (
    API_ORIGIN,
    DOCUMENT_ID,
    FakeClock,
    FakeTransport,
    assert_safe_failure,
    config_dict,
    document_status,
    happy_responses,
    response,
    run,
)


def test_unknown_status_outcome_retries_same_document_and_finishes():
    replies = happy_responses()
    replies.insert(3, TimeoutError("synthetic transport timeout"))
    transport = FakeTransport(replies)
    clock = FakeClock()
    events = []

    result = run(transport, clock=clock, progress=events.append)

    assert result["status"] == "APPLICATION_SMOKE_PASSED"
    assert result["completed_steps"] == ["CREATE", "UPLOAD", "SUBMIT", "STATUS", "RESULT", "REPLAY"]
    assert result["requests"] == len(transport.calls) == 7
    assert [call["method"] for call in transport.calls] == ["POST", "PUT", "POST", "GET", "GET", "GET", "POST"]
    first_status, next_status = transport.calls[3:5]
    status_url = f"{API_ORIGIN}/api/v2/documents/{DOCUMENT_ID}"
    assert first_status["url"] == next_status["url"] == status_url
    assert first_status["headers"] == next_status["headers"]
    assert first_status["body"] is None and next_status["body"] is None
    assert clock.delays == [config_dict()["poll_interval_seconds"]]
    assert [event["requests"] for event in events
            if event["stage"] == "STATUS" and event["status"] == "BEFORE_REQUEST"] == [4, 5]
    create, replay = transport.calls[0], transport.calls[-1]
    assert replay["headers"]["Idempotency-Key"] == create["headers"]["Idempotency-Key"]
    assert replay["body"] == create["body"]


def test_status_retry_cap_applies_across_successful_polls():
    pending = response(document_status(lifecycle="PROCESSING"))
    replies = happy_responses()[:3] + [TimeoutError(), pending, TimeoutError(), TimeoutError()]
    transport = FakeTransport(replies)

    assert assert_safe_failure(transport) == "REQUEST_OUTCOME_UNKNOWN"
    assert len(transport.calls) == 7
    assert all(call["url"].endswith("/" + DOCUMENT_ID) for call in transport.calls[3:])


def test_status_retry_uses_existing_request_budget():
    pending = response(document_status(lifecycle="PROCESSING"))
    replies = happy_responses()[:3] + [pending, pending, TimeoutError()]
    transport = FakeTransport(replies)
    options = {**config_dict(), "max_requests": 6}

    assert assert_safe_failure(transport, options=options) == "REQUEST_BUDGET_EXHAUSTED"
    assert len(transport.calls) == 6


def test_status_retry_never_extends_the_deadline():
    transport = FakeTransport(happy_responses()[:3] + [TimeoutError()])
    options = {**config_dict(), "timeout_seconds": 30, "poll_interval_seconds": 30}
    clock = FakeClock()

    assert assert_safe_failure(transport, options=options, clock=clock) == "TIME_BUDGET_EXHAUSTED"
    assert len(transport.calls) == 4
    assert clock.delays == [30]


@pytest.mark.parametrize("index", [0, 1, 2, 4, 5], ids=["create", "upload", "submit", "result", "replay"])
def test_other_unknown_request_outcomes_are_not_retried(index):
    replies = happy_responses()
    replies[index] = TimeoutError("synthetic transport timeout")
    transport = FakeTransport(replies)

    assert assert_safe_failure(transport) == "REQUEST_OUTCOME_UNKNOWN"
    assert len(transport.calls) == index + 1
