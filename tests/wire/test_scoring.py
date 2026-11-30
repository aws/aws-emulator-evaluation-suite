"""Tests for wire.scoring — verdict model and aggregation.

What a failed step diverged on: status, error code, message, body field, header or other.
"""

import hashlib
import json
from pathlib import Path

import pytest

from fidelity_tests_runner.wire.caller import StepResponse
from fidelity_tests_runner.wire.diff import DIMENSIONS, dimension
from fidelity_tests_runner.wire.encoding import WIRE_LENGTH, WIRE_SHA256
from fidelity_tests_runner.wire.replay import (
    DocumentOutcome,
    _poll_unmet_diff,
    budget_spent_reason,
    poll_capped_reason,
)
from fidelity_tests_runner.wire.scoring import StepVerdict, evaluate_barriers, score_verdicts


def _by_dimension(**counts):
    return {d: counts.get(d, 0) for d in DIMENSIONS}


def _make_verdict(passed=True, blocked=False):
    v = StepVerdict(1, "task", "sqs", "SendMessage")
    v.passed = passed
    v.blocked = blocked
    v.status_ok = passed
    v.status = None if blocked else 200 if passed else 500
    return v


def test_score_all_passed():
    verdicts = [_make_verdict(passed=True) for _ in range(5)]
    result = score_verdicts(verdicts)
    assert result == {
        "passed": 5,
        "failed": 0,
        "blocked": 0,
        "total": 5,
        "score_pct": 100.0,
        "goldens_discarded": 0,
        "skipped": 0,
        "poll_capped": 0,
        "timed_out": 0,
        "task_passed": 5,
        "task_total": 5,
        "task_score_pct": 100.0,
        "diverged_by_dimension": _by_dimension(),
        "message_only": 0,
    }


def test_score_some_failed():
    verdicts = [_make_verdict(passed=True) for _ in range(3)] + [_make_verdict(passed=False)]
    result = score_verdicts(verdicts)
    assert result == {
        "passed": 3,
        "failed": 1,
        "blocked": 0,
        "total": 4,
        "score_pct": 75.0,
        "goldens_discarded": 0,
        "skipped": 0,
        "poll_capped": 0,
        "timed_out": 0,
        "task_passed": 3,
        "task_total": 4,
        "task_score_pct": 75.0,
        "diverged_by_dimension": _by_dimension(status=1),
        "message_only": 0,
    }


def test_score_blocked_counted_as_failures():
    verdicts = [_make_verdict(passed=True), _make_verdict(blocked=True)]
    result = score_verdicts(verdicts)
    assert result == {
        "passed": 1,
        "failed": 1,
        "blocked": 1,
        "total": 2,
        "score_pct": 50.0,
        "goldens_discarded": 0,
        "skipped": 0,
        "poll_capped": 0,
        "timed_out": 0,
        "task_passed": 1,
        "task_total": 2,
        "task_score_pct": 50.0,
        "diverged_by_dimension": _by_dimension(other=1),
        "message_only": 0,
    }


def test_score_empty():
    assert score_verdicts([]) == {
        "passed": 0,
        "failed": 0,
        "blocked": 0,
        "goldens_discarded": 0,
        "skipped": 0,
        "poll_capped": 0,
        "timed_out": 0,
        "task_passed": 0,
        "task_total": 0,
        "task_score_pct": 0.0,
        "diverged_by_dimension": _by_dimension(),
        "message_only": 0,
        "total": 0,
        "score_pct": 0.0,
    }


def test_verdict_to_dict_passed():
    v = StepVerdict(1, "setup", "s3", "CreateBucket")
    v.status = 200
    v.status_ok = True
    v.passed = True
    d = v.to_dict()
    assert d["passed"] is True
    assert "blocked" not in d
    assert "diffs" not in d


def test_verdict_to_dict_failed():
    v = StepVerdict(2, "task", "s3", "GetObject")
    v.status = 200
    v.status_ok = True
    v.passed = False
    v.diffs = [("$.Body", "value_mismatch")]
    v.request_path = "/"
    v.actual_body = {"Body": "wrong"}
    v.expected_body = {"Body": "correct"}
    d = v.to_dict()
    assert d["passed"] is False
    assert d["diffs"] == [{"path": "$.Body", "reason": "value_mismatch"}]
    assert d["diverged"] == ["field"]
    assert "request" in d


def test_verdict_to_dict_blocked():
    v = StepVerdict(3, "task", "kms", "Encrypt")
    v.blocked = True
    v.blocked_reason = "request body: key_arn"
    d = v.to_dict()
    assert d["blocked"] is True
    assert d["blocked_reason"] == "request body: key_arn"
    assert d["diverged"] == ["other"]


def test_evaluate_barriers_no_barrier():
    doc = {"phases": [{"name": "setup"}, {"name": "task"}]}
    verdicts = [_make_verdict()]
    results = evaluate_barriers(doc, verdicts)
    assert results == [("setup", True), ("task", True)]


def test_evaluate_barriers_status_ok_fails():
    doc = {"phases": [{"name": "setup", "barrier": ["all-steps-status-ok"]}]}
    v = StepVerdict(1, "setup", "s3", "CreateBucket")
    v.status_ok = False
    results = evaluate_barriers(doc, [v])
    assert results == [("setup", False)]


def _verdict(phase="task", passed=True, optional=False, skipped=False):
    v = StepVerdict(1, phase, "sqs", "SendMessage")
    v.passed = v.status_ok = passed
    v.optional = optional
    if skipped:
        v.not_needed_reason = "nothing to tear down"
    return v


def test_the_task_score_counts_only_task_steps_that_are_graded():
    """Setup, teardown, optional and skipped steps pass without testing the behavior."""
    verdicts = [
        _verdict("setup"),
        _verdict("task", passed=False),
        _verdict("task"),
        _verdict("task", optional=True),
        _verdict("teardown"),
        _verdict("teardown", skipped=True),
    ]
    out = score_verdicts(verdicts)
    assert (out["passed"], out["total"]) == (5, 6), "the step score keeps every step"
    assert (out["task_passed"], out["task_total"], out["task_score_pct"]) == (1, 2, 50.0)
    assert verdicts[3].to_dict()["optional"] is True


def test_a_blocked_task_step_fails_the_task_score():
    blocked = _verdict("task", passed=False)
    blocked.blocked = True
    out = score_verdicts([_verdict("task"), blocked])
    assert (out["task_passed"], out["task_total"]) == (1, 2)


def test_a_passed_step_lists_no_divergence():
    assert "diverged" not in _verdict("task").to_dict()


def test_failed_task_steps_are_counted_per_dimension_and_message_only():
    """A step counts once in each dimension it diverged on; only graded task steps count."""

    def failed(phase="task", status_ok=True, diffs=(), error=None, optional=False):
        v = _verdict(phase, passed=False, optional=optional)
        v.status_ok, v.expected_status, v.diffs, v.error = status_ok, 400, list(diffs), error
        v.status = None if error else 400 if status_ok else 500
        return v

    verdicts = [
        failed(diffs=[("$.message", "value_mismatch")]),
        failed(diffs=[("$.message", "value_mismatch"), ("$.Item", "missing")]),
        failed(status_ok=False),
        failed(status_ok=False, diffs=[("$.__type", "value_mismatch")]),
        failed(status_ok=False, error="connection reset"),
        failed(diffs=[("$headers.etag", "value_mismatch")]),
        failed("setup", status_ok=False),
        failed(optional=True, diffs=[("$.message", "missing")]),
    ]
    verdicts[-1].passed = True
    out = score_verdicts(verdicts)
    assert out["diverged_by_dimension"] == _by_dimension(
        status=2, code=1, message=2, field=1, header=1, other=1
    )
    assert out["message_only"] == 1
    assert verdicts[3].diverged == ["status", "code"]


def test_a_spent_budget_is_other_and_not_a_status():
    """The step during which the budget ran out got no answer to grade a status by."""
    v = StepVerdict(1, "task", "sqs", "SendMessage")
    v.timed_out, v.diffs = True, [("$", budget_spent_reason(300))]
    assert v.diverged == ["other"]


_BODY_KEYS = ("actual_body", "actual_headers", "expected_body", "expected_headers")


def _sent_and_passed():
    v = _verdict("task")
    v.actual_body, v.actual_headers = {"ETag": "e1"}, {"etag": "e1"}
    v.expected_body, v.expected_headers = {"ETag": "e0"}, {"etag": "e0"}
    return v


def test_a_passed_step_keeps_its_bodies_only_when_asked():
    v = _sent_and_passed()
    assert not set(_BODY_KEYS) & set(v.to_dict())
    kept = v.to_dict(keep_bodies=True)
    assert {k: kept[k] for k in _BODY_KEYS} == {
        "actual_body": {"ETag": "e1"},
        "actual_headers": {"etag": "e1"},
        "expected_body": {"ETag": "e0"},
        "expected_headers": {"etag": "e0"},
    }
    assert "request" not in kept


def test_keep_bodies_adds_nothing_to_a_skipped_or_blocked_step_and_keeps_a_failure_whole():
    skipped = _verdict("teardown", skipped=True)
    blocked = _verdict("task", passed=False)
    blocked.blocked = True
    for v in (skipped, blocked):
        assert not set(_BODY_KEYS) & set(v.to_dict(keep_bodies=True))
    failed = _sent_and_passed()
    failed.passed = failed.status_ok = False
    assert failed.to_dict(keep_bodies=True) == failed.to_dict()


def _sentinel(raw: bytes) -> dict:
    return {WIRE_SHA256: hashlib.sha256(raw).hexdigest(), WIRE_LENGTH: len(raw)}


def test_a_failed_step_reports_a_bytes_body_or_header_by_digest_and_length():
    part = b"\x00" * (5 * 1024 * 1024)
    v = _verdict("task", passed=False)
    v.request_path, v.request_body = "/k?partNumber=1", part
    v.request_headers = {"content-md5": b"\x01\x02", "x-amz-meta": [bytearray(b"ab")]}
    v.actual_body, v.actual_headers = bytearray(b"\xff"), {"etag": "e1"}
    d = v.to_dict()
    assert d["request"] == {
        "path": "/k?partNumber=1",
        "headers": {"content-md5": _sentinel(b"\x01\x02"), "x-amz-meta": [_sentinel(b"ab")]},
        "body": _sentinel(part),
    }
    assert d["actual_body"] == _sentinel(b"\xff") and d["actual_headers"] == {"etag": "e1"}
    assert json.loads(json.dumps(d)) == d


def test_a_kept_passed_body_in_bytes_is_reported_by_digest_and_length():
    v = _sent_and_passed()
    v.actual_body = b"payload"
    assert v.to_dict(keep_bodies=True)["actual_body"] == _sentinel(b"payload")
    assert v.actual_body == b"payload", "the verdict itself keeps the bytes"


def test_a_bytes_value_a_diff_names_is_reported_by_digest_and_length():
    v = _verdict("task", passed=False)
    v.expected_body, v.actual_body = {"Body": "x"}, b"\x00\x01"
    v.diffs = [("$", "type mismatch")]
    v.diff_details = [
        {"path": "$", "reason": "type mismatch", "expected": "x", "actual": b"\x00\x01"}
    ]
    d = v.to_dict()
    assert d["diff_details"][0]["actual"] == _sentinel(b"\x00\x01")
    assert d["expected_body"] == {"Body": "x"}
    assert json.loads(json.dumps(d)) == d


@pytest.mark.parametrize(
    "path,reason,dim",
    [
        ("$.__type", "value_mismatch", "code"),
        ("$.code", "missing", "code"),
        ("$.Error.Code", "value_mismatch", "code"),
        ("$.Errors.Error[0].Code", "missing", "code"),
        ("$.ErrorResponse.Error.Type", "value_mismatch", "code"),
        ("$.Error", "missing", "code"),
        ("$.Response.Errors", "missing", "code"),
        ("$", "empty_body", "code"),
        ("$.message", "value_mismatch", "message"),
        ("$.Message", "missing", "message"),
        ("$.Error.Message", "value_mismatch", "message"),
        ("$.errorMessage", "value_mismatch", "message"),
        ("$.CancellationReasons[0].Code", "value_mismatch", "code"),
        ("$.TableName", "missing", "field"),
        ('$.Items[Id="a.Code"].V', "value_mismatch", "field"),
        ("$headers.x-amzn-ErrorType", "value_mismatch", "code"),
        ("$headers.etag", "missing", "header"),
    ],
)
def test_an_error_step_diff_names_its_dimension(path, reason, dim):
    assert dimension(path, reason, error_step=True) == dim


@pytest.mark.parametrize(
    "path,dim",
    [
        ("$.Message", "field"),
        ("$.Error.Code", "field"),
        ("$.Errors[0].Code", "field"),
        ("$", "field"),
        ("$headers.x-amzn-query-error", "code"),
        ("$headers.content-type", "header"),
    ],
)
def test_a_success_step_has_no_error_code_or_message_in_its_body(path, dim):
    """A ``Message`` member of a 2xx answer, or a partial failure's ``Code``, is a field."""
    assert dimension(path, "value_mismatch", error_step=False) == dim


_UNTIL = {"path": "$.Status", "until": ["ACTIVE"], "fail_on": ["F"]}


@pytest.mark.parametrize(
    "reason",
    [
        poll_capped_reason(60),
        budget_spent_reason(300),
        _poll_unmet_diff({"until_status": [200]}, StepResponse(404, {}, {}, None), 3, "pending")[1],
        _poll_unmet_diff({"until_error": ["X"]}, StepResponse(200, {}, {}, None), 3, "pending")[1],
        _poll_unmet_diff(_UNTIL, StepResponse(200, {"Status": "C"}, {}, None), 3, "pending")[1],
        _poll_unmet_diff(_UNTIL, StepResponse(200, {"Status": "F"}, {}, None), 3, "failed")[1],
        "paginate: more than max_pages 5 pages",
    ],
)
def test_a_replay_reason_is_other(reason):
    assert dimension("$.Status", reason, error_step=True) == "other"


def outcome_of(name, verdicts):
    return Path(f"{name}.json"), DocumentOutcome(name, score_verdicts(verdicts), verdicts)
