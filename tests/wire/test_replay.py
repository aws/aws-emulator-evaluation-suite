"""The in-memory replay driver: replayable_reason and replay_documents.

A ``poll`` step is re-fired until a body value reaches a terminal state, and graded once.

``poll_cap_s`` holds each poll's wall budget to the cap and names the steps it ends.

``budget_s`` bounds a wire fidelity test's steps: authored waits are waited in full, never past it.

``shape:array-excludes:<json array>`` replays with its placeholders resolved as in a golden.

``{{az}}`` names a zone of the target region, in a request and in a regex policy.

A minted binding's ``transform`` reshapes the captured text before later steps send it.

Content-Length on a 1xx, 204 or 304 answer grades nothing (RFC 9110 §8.6).

The `generated` binding kind: a value produced ONCE per wire fidelity test replay; the `uuid`
generator gives a version-4 UUID a golden may echo. Every sent step reports its elapsed time.

A teardown step with ``only_if_minted`` is sent only when its named bindings are bound.

A teardown step whose resource an optional setup step never created has nothing to remove.

An ``input`` binding's pinned value resolves the bindings it names, transitively.

``{{foreign_region}}`` is a region other than the target's, and a ``shape:regex`` policy resolves
placeholders as literal text, so a wire fidelity test replays the same in any region.

Grading a golden body outside the task phase: opt-in only, and never silently discarded.

A teardown step marked ``skip_if_unminted`` is skipped when what it removes was never minted.

Minted bindings with ``type: json`` carry JSON values; ``optional`` ones may be absent.

An answer to a request the target cannot route ends a poll and a ``retry_on_status`` loop.

A verdict describes what it compared: expected status, headers and diff values.

The `verified_domain` env binding: the target's own domain, else a fresh non-reserved name.
"""

import base64
import copy
import json
import re
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from fidelity_tests_runner.wire import replay
from fidelity_tests_runner.wire import replay as replay_mod
from fidelity_tests_runner.wire.caller import StepResponse
from fidelity_tests_runner.wire.encoding import encode_request_body
from fidelity_tests_runner.wire.placeholders import (
    as_text,
    omit_members,
    substitute,
    whole_placeholder,
)
from fidelity_tests_runner.wire.replay import (
    BUDGET_SPENT_BLOCKED,
    FIXTURE_BUDGET_S,
    REPLAY_DOMAIN_PARENT,
    STREAMING_BODY_PLACEHOLDER,
    DocumentOutcome,
    InvalidBinding,
    _apply_binding_transform,
    _describe_diffs,
    _run_step,
    availability_zone,
    error_codes,
    foreign_region,
    poll_attempts,
    replay_documents,
    replay_fixture,
    replayable_reason,
    unroutable,
)
from fidelity_tests_runner.wire.scoring import StepVerdict, score_verdicts

SAMPLE_DOC = {
    "schema": "sim2real-fixture/v3",
    "id": "doc-a",
    "bindings": [{"name": "account", "kind": "env"}, {"name": "region", "kind": "env"}],
    "phases": [{"name": "task"}],
    "steps": [
        {
            "index": 1,
            "phase": "task",
            "service": "sqs",
            "operation": "ListQueues",
            "input": {"method": "POST", "path": "/", "headers": {}, "body": {}},
            "output": {"status": 200, "body": {"QueueUrls": []}, "headers": {}},
        }
    ],
}


class _StubResponse:
    def __init__(self, status=200, body=None, headers=None, transport_error=None):
        self.status = status
        self.body = {} if body is None else body
        self.headers = headers or {}
        self.transport_error = transport_error


class _StubCaller:
    """Records every fire so the driver's sequencing is observable."""

    def __init__(self, response=None):
        self.fire_calls = []
        self._response = response or _StubResponse()

    def fire(self, service, step, body):
        self.fire_calls.append((service, step["operation"]))
        return self._response


@pytest.mark.parametrize(
    "doc,expected_fragment",
    [
        ({}, "empty"),
        (None, "empty"),
        ({"schema": "sim2real-fixture/v2", "steps": [{}]}, "unsupported wire fidelity test schema"),
        ({"schema": "sim2real-fixture/v3"}, "no steps"),
        ({"schema": "sim2real-fixture/v3", "steps": []}, "no steps"),
    ],
)
def test_replayable_reason_rejects(doc, expected_fragment):
    reason = replayable_reason(doc)
    assert reason is not None and expected_fragment in reason


def test_replayable_reason_accepts_a_v3_document_with_steps():
    assert replayable_reason(SAMPLE_DOC) is None


def test_unreplayable_document_is_reported_not_dropped():
    caller = _StubCaller()
    docs = [("good", SAMPLE_DOC), ("bad", {"schema": "nope"})]
    outcomes = replay_documents(docs, caller, "000000000000", "us-east-1")
    assert len(outcomes) == len(docs)  # one outcome per document, always
    assert outcomes[0].unreplayable is None
    assert outcomes[1].unreplayable is not None
    # A wire fidelity test defect: never contacted, not scored.
    assert outcomes[1].replay_error is None
    assert outcomes[1].unreplayable
    assert not outcomes[0].unreplayable
    # A rejected document must not consume a request.
    assert caller.fire_calls == [("sqs", "ListQueues")]


def test_outcomes_are_returned_in_input_order():
    """Callers zip outcomes against their own input list, so order is part of the contract."""
    caller = _StubCaller()
    docs = [(f"id-{i}", SAMPLE_DOC if i % 2 == 0 else {"schema": "nope"}) for i in range(6)]
    outcomes = replay_documents(docs, caller, "000000000000", "us-east-1")
    assert [o.fixture_id for o in outcomes] == [d[0] for d in docs]


def test_a_raising_document_does_not_abort_the_run():
    class _Exploding(_StubCaller):
        def fire(self, service, step, body):
            raise RuntimeError("boom")

    caller = _Exploding()
    docs = [("a", SAMPLE_DOC), ("b", SAMPLE_DOC)]
    outcomes = replay_documents(docs, caller, "000000000000", "us-east-1")
    assert len(outcomes) == 2
    assert all("RuntimeError: boom" in o.replay_error for o in outcomes)


def test_a_raising_replay_is_a_scoreable_failure_not_an_unreplayable_fixture():
    """A replay that raised contacted the target, so it is a failed wire fidelity test, not an
    unreplayable one.
    """

    class _Exploding(_StubCaller):
        def fire(self, service, step, body):
            raise RuntimeError("boom")

    (outcome,) = replay_documents([("a", SAMPLE_DOC)], _Exploding(), "000000000000", "us-east-1")
    assert outcome.unreplayable is None  # NOT a wire fidelity test defect
    assert not outcome.unreplayable  # so it counts
    assert outcome.not_up is False  # and "boom" is not a bootstrap failure


def test_a_replay_that_could_not_connect_is_flagged_not_up():
    """A replay that raised a connection failure is a failed test flagged ``not_up``."""

    class _Unreachable(_StubCaller):
        def fire(self, service, step, body):
            raise OSError("Could not connect to the endpoint URL: http://127.0.0.1:1/")

    (outcome,) = replay_documents([("a", SAMPLE_DOC)], _Unreachable(), "000000000000", "us-east-1")
    assert outcome.not_up is True
    assert not outcome.unreplayable


def test_a_returned_transport_error_flags_not_up_even_though_nothing_raised():
    """A returned transport error on every step flags ``not_up`` although nothing raised."""
    caller = _StubCaller(
        response=_StubResponse(
            status=None,
            transport_error="Could not connect to the endpoint URL: http://127.0.0.1:1/",
        )
    )
    (outcome,) = replay_documents([("a", SAMPLE_DOC)], caller, "000000000000", "us-east-1")
    assert outcome.replay_error is None, "the real caller returns rather than raises"
    assert outcome.not_up is True
    assert not outcome.unreplayable


def test_one_failed_request_among_answering_steps_is_not_a_down_target():
    """One transport error among answered steps is not a down target."""
    two_step = {
        **SAMPLE_DOC,
        "steps": [SAMPLE_DOC["steps"][0], {**SAMPLE_DOC["steps"][0], "index": 2}],
    }

    class _FailsSecond(_StubCaller):
        def fire(self, service, step, body):
            super().fire(service, step, body)
            if step["index"] == 2:
                return _StubResponse(status=None, transport_error="Connection refused")
            return _StubResponse(200, {"QueueUrls": []})

    (outcome,) = replay_documents([("a", two_step)], _FailsSecond(), "000000000000", "us-east-1")
    assert outcome.not_up is False
    assert not outcome.unreplayable


def test_on_outcome_callback_fires_once_per_document_in_order():
    caller = _StubCaller()
    seen = []
    docs = [("a", SAMPLE_DOC), ("b", {"schema": "nope"}), ("c", SAMPLE_DOC)]
    outcomes = replay_documents(
        docs, caller, "000000000000", "us-east-1", on_outcome=lambda o: seen.append(o.fixture_id)
    )
    assert seen == ["a", "b", "c"]
    assert [o.fixture_id for o in outcomes] == seen


def test_document_outcome_defaults_are_empty_not_none():
    outcome = DocumentOutcome("x")
    assert outcome.score == {}
    assert outcome.verdicts == []
    assert outcome.unreplayable is None
    assert outcome.replay_error is None
    assert outcome.not_up is False
    assert not outcome.unreplayable


@pytest.mark.parametrize(
    "path,policy,expected_fragment",
    [
        ("$.Items", "shape:sorted", "unknown match policy"),
        ("$.Name", "shape:regex:[", "invalid regex"),
        ("$headers.x-amz-id", "shape:list", "does not apply to header"),
    ],
)
def test_a_match_policy_the_engine_cannot_apply_is_unreplayable(path, policy, expected_fragment):
    step = {**SAMPLE_DOC["steps"][0], "match": {"overrides": [{"path": path, "policy": policy}]}}
    reason = replayable_reason({**SAMPLE_DOC, "steps": [step]})
    assert reason is not None and expected_fragment in reason


def test_implemented_match_policies_are_replayable():
    overrides = [
        {"path": "$.Arn", "policy": "shape:arn"},
        {"path": "$.Items", "policy": "shape:array-unordered"},
        {"path": "$headers.x-amz-id", "policy": "shape:regex:[a-z]+"},
    ]
    step = {**SAMPLE_DOC["steps"][0], "match": {"overrides": overrides}}
    assert replayable_reason({**SAMPLE_DOC, "steps": [step]}) is None


def test_a_step_endpoint_is_substituted_and_blocks_when_unminted():

    seen = []

    class _Caller(_StubCaller):
        def fire(self, service, step, body):
            seen.append(step.get("endpoint"))
            return _StubResponse(body={"endpointAddress": "a1.jobs.iot.us-west-2.amazonaws.com"})

    step = {**SAMPLE_DOC["steps"][0], "endpoint": "https://{{jobs}}"}
    doc = {**SAMPLE_DOC, "steps": [step]}
    (blocked,) = replay_fixture(doc, _Caller(), "123456789012", "us-west-2")
    assert blocked.blocked and seen == []
    doc["bindings"] = [*SAMPLE_DOC["bindings"], {"name": "jobs", "kind": "input", "pinned": "h"}]
    replay_fixture(doc, _Caller(), "123456789012", "us-west-2")
    assert seen == ["https://h"]


class _Response:
    def __init__(self, status, body, transport_error=None, error_code=None):
        self.status, self.body, self.headers = status, body, {}
        self.transport_error, self.error_code = transport_error, error_code


class _Caller:
    """Answers each send with the next of ``answers``, repeating the last."""

    def __init__(self, *answers):
        self.answers, self.sent = list(answers), 0

    def reset(self):
        return None

    def fire(self, service, step, body):
        self.sent += 1
        return self.answers[min(self.sent, len(self.answers)) - 1]


def _table(status, **extra):
    return _Response(200, {"Table": {"TableName": "t", "TableStatus": status, **extra}})


class _Clock(list):
    """The sleeps taken; the monotonic clock advances by each and by nothing else."""

    now = 0.0

    def sleep(self, seconds):
        self.append(seconds)
        self.now += seconds


@pytest.fixture
def sleeps(monkeypatch):
    clock = _Clock()
    monkeypatch.setattr(replay.time, "sleep", clock.sleep)
    monkeypatch.setattr(replay.time, "monotonic", lambda: clock.now)
    return clock


def _poll():
    return {"path": "$.Table.TableStatus", "until": ["ACTIVE"], "max_attempts": 6, "delay": 2.0}


def _step(**over):
    step = {
        "index": 1,
        "phase": "task",
        "service": "dynamodb",
        "operation": "DescribeTable",
        "region": "us-east-1",
        "input": {"method": "POST", "path": "/", "headers": {}, "body": {"TableName": "t"}},
        "output": {"status": 200, "body": {"Table": {"TableName": "t", "TableStatus": "ACTIVE"}}},
        "match": {"mode": "golden"},
        "poll": _poll(),
    }
    step.update(over)
    return step


def _run(step, caller, fast=False, phase="task"):
    return _run_step(step, phase, caller, {}, {}, fast=fast)


def test_a_target_already_terminal_passes_on_its_first_answer(sleeps):
    caller = _Caller(_table("ACTIVE"))
    v = _run(_step(), caller)
    assert v.passed and caller.sent == 1 and v.polls == 1
    assert sleeps == []
    assert v.to_dict()["polls"] == 1


def test_the_step_is_re_fired_until_terminal_and_that_response_is_graded(sleeps):
    caller = _Caller(_table("CREATING"), _table("CREATING"), _table("ACTIVE"), _table("DELETING"))
    v = _run(_step(), caller)
    assert v.passed and not v.diffs
    assert caller.sent == 3 and v.polls == 3
    assert sleeps == [2.0, 2.0]
    assert v.actual_body["Table"]["TableStatus"] == "ACTIVE"


def test_until_never_reached_fails_with_its_reason(sleeps):
    caller = _Caller(_table("CREATING"))
    v = _run(_step(match={"mode": "shape"}), caller)
    assert not v.passed and caller.sent == 6 and v.poll_unmet
    assert v.diffs == [("$.Table.TableStatus", "poll: not in ['ACTIVE'] after 6 attempt(s)")]
    assert v.diff_details[0]["actual"] == "CREATING"
    assert v.to_dict()["poll_unmet"] is True


def test_a_met_poll_is_not_unmet(sleeps):
    v = _run(_step(), _Caller(_table("CREATING"), _table("ACTIVE")))
    assert v.passed and not v.poll_unmet and "poll_unmet" not in v.to_dict()


def test_a_fail_on_value_stops_the_poll_at_once_as_failed(sleeps):
    step = _step(poll={**_poll(), "until": ["ACTIVE"], "fail_on": ["FAILED"]})
    caller = _Caller(_table("CREATING"), _table("FAILED"), _table("ACTIVE"))
    v = _run(step, caller)
    assert caller.sent == 2 and not v.passed and v.poll_unmet
    assert ("$.Table.TableStatus", "poll: 'FAILED' is in fail_on after 2 attempt(s)") in v.diffs


def test_until_matches_a_boolean_only_as_a_boolean(sleeps):
    step = _step(
        output={"status": 200, "body": {}},
        poll={**_poll(), "path": "$.Ready", "until": [True], "max_attempts": 2},
    )
    v = _run(step, _Caller(_Response(200, {"Ready": 1})))
    assert v.poll_unmet and v.polls == 2
    v = _run(step, _Caller(_Response(200, {"Ready": 1}), _Response(200, {"Ready": True})))
    assert v.passed and not v.poll_unmet


def _gone(type_="com.amazonaws.dynamodb.v20120810#ResourceNotFoundException", code=None):
    return _Response(400, {"__type": type_}, error_code=code)


def _delete_wait(**poll):
    return _step(
        expect_status=400,
        output={"status": 400, "body": {}},
        poll={"max_attempts": 6, "delay": 2.0, **poll},
    )


def test_until_error_matches_the_code_botocore_reads_never_the_raw_type(sleeps):
    step = _delete_wait(until_error=["ResourceNotFoundException"])
    caller = _Caller(_table("DELETING"), _gone(code="ResourceNotFoundException"))
    v = _run(step, caller)
    assert v.passed and caller.sent == 2 and not v.poll_unmet
    unparsed = _gone(type_="ResourceNotFoundException", code=None)
    v = _run(step, _Caller(unparsed))
    assert v.poll_unmet and v.polls == 6
    assert (
        "$",
        "poll: error code None not in ['ResourceNotFoundException'] after 6 attempt(s)",
    ) in (v.diffs)


def test_until_status_stops_on_the_status(sleeps):
    step = _delete_wait(until_status=[400])
    caller = _Caller(_table("DELETING"), _table("DELETING"), _gone())
    v = _run(step, caller)
    assert v.passed and caller.sent == 3 and v.polls == 3
    v = _run(step, _Caller(_table("DELETING")))
    assert v.poll_unmet and ("$", "poll: status 200 not in [400] after 6 attempt(s)") in v.diffs


def test_a_transport_error_leaves_the_poll_unmet(sleeps):
    v = _run(_step(), _Caller(_Response(None, None, transport_error="connection refused")))
    assert v.poll_unmet and v.polls == 1


def test_fast_replay_shortens_the_interval_and_keeps_the_wall_budget(sleeps):
    step = _step(poll={**_poll(), "delay": 10.0}, delay_before=5)
    v = _run(step, _Caller(_table("CREATING")), fast=True)
    assert not v.passed and v.poll_unmet
    assert set(sleeps) == {0.1} and sleeps.now == pytest.approx(50, abs=0.11)
    assert v.polls == len(sleeps) + 1
    sleeps.clear()
    v = _run(_step(poll={**_poll(), "delay": 0.0625}), _Caller(_table("CREATING")), fast=True)
    assert sleeps == [0.0625] * 5 and v.polls == 6


def test_fast_replay_gives_an_emulator_the_time_real_aws_gets(sleeps):
    """An emulator that turns ACTIVE after 3 s passes fast within a 5 x 2 s poll; after 9 s, not."""

    class Converging:
        def __init__(self, after):
            self.after, self.sent = after, 0

        def fire(self, service, step, body):
            self.sent += 1
            return _table("ACTIVE" if sleeps.now >= self.after else "CREATING")

    v = _run(_step(), Converging(3.0), fast=True)
    assert v.passed and not v.poll_unmet and sleeps.now == pytest.approx(3.0, abs=0.11)
    sleeps.now = 0.0
    v = _run(_step(), Converging(11.0), fast=True)
    assert not v.passed and v.poll_unmet


def test_delay_before_is_waited_once(sleeps):
    _run(_step(delay_before=7), _Caller(_table("CREATING"), _table("ACTIVE")))
    assert sleeps == [7, 2.0]


def test_an_absent_value_keeps_polling(sleeps):
    caller = _Caller(_Response(200, {"Table": {}}), _table("ACTIVE"))
    assert _run(_step(), caller).passed and caller.sent == 2


def test_a_poll_can_wait_for_an_error_body(sleeps):
    gone = _Response(400, {"__type": "ResourceNotFoundException"})
    step = _step(
        expect_status=400,
        output={"status": 400, "body": {"__type": "ResourceNotFoundException"}},
        poll={**_poll(), "path": "$.__type", "until": ["ResourceNotFoundException"]},
    )
    caller = _Caller(_table("DELETING"), gone)
    v = _run(step, caller)
    assert v.passed and caller.sent == 2


def test_a_transport_error_ends_the_poll(sleeps):
    caller = _Caller(_Response(None, None, transport_error="connection refused"), _table("ACTIVE"))
    v = _run(_step(), caller)
    assert caller.sent == 1 and not v.passed
    assert not any(reason.startswith("poll:") for _, reason in v.diffs)


def test_retry_on_status_applies_to_each_send(sleeps):
    throttled = _Response(429, {"__type": "ThrottlingException"})
    caller = _Caller(_table("CREATING"), throttled, _table("ACTIVE"))
    v = _run(_step(retry_on_status=[429]), caller)
    assert v.passed and caller.sent == 3 and v.polls == 2


def test_until_not_reached_fails_a_step_graded_on_status_alone(sleeps):
    step = _step(phase="setup", poll={**_poll(), "max_attempts": 1})
    v = _run(step, _Caller(_table("CREATING")), phase="setup")
    assert v.status_ok and not v.passed


def test_a_step_without_poll_reports_no_polls(sleeps):
    step = _step()
    step.pop("poll")
    v = _run(step, _Caller(_table("CREATING")))
    assert v.polls == 0 and "polls" not in v.to_dict()


def test_bindings_are_captured_from_the_response_that_stopped_the_poll(sleeps):
    stream = {"phase": "task", "step": 1, "path": "$.Table.LatestStreamArn"}
    describe_stream = _step(
        index=2,
        operation="DescribeStream",
        input={"method": "POST", "path": "/", "headers": {}, "body": {"S": "{{stream}}"}},
        output={"status": 200, "body": {}},
    )
    describe_stream.pop("poll")
    doc = {
        "schema": "sim2real-fixture/v3",
        "id": "ddb-wait",
        "bindings": [{"name": "stream", "kind": "minted", "origin": stream}],
        "phases": [{"name": "task"}],
        "steps": [_step(), describe_stream],
    }
    sent: list = []
    caller = _Caller(_table("CREATING"), _table("ACTIVE", LatestStreamArn="arn:final"), _table("x"))
    fire = caller.fire
    caller.fire = lambda service, step, body: sent.append(body) or fire(service, step, body)
    verdicts = replay_fixture(doc, caller, "123456789012", "us-east-1")
    assert [v.passed for v in verdicts] == [True, True]
    assert sent[-1] == {"S": "arn:final"}


def test_pagination_follows_from_the_response_that_stopped_the_poll(sleeps, monkeypatch):
    seen = []

    def follow(spec, step, body, first, fire):
        seen.append(first.body["Table"]["TableStatus"])
        return first, 1, []

    monkeypatch.setattr(replay, "follow", follow)
    paginate = {"input_token": "T", "output_token": "N", "items": "$.L", "max_pages": 2}
    v = _run(_step(paginate=paginate), _Caller(_table("CREATING"), _table("ACTIVE")))
    assert v.passed and seen == ["ACTIVE"]


def test_an_unmet_poll_is_not_paged(sleeps, monkeypatch):
    seen = []
    monkeypatch.setattr(replay, "follow", lambda *a: seen.append(a) or (a[3], 1, []))
    paginate = {"input_token": "T", "output_token": "N", "items": "$.L", "max_pages": 2}
    v = _run(_step(paginate=paginate), _Caller(*[_table("CREATING")] * 10))
    assert v.poll_unmet and not v.passed and seen == []


def _answer(status, type_=None, code=None, header=None):
    response = _Response(
        status, {"__type": type_, "message": "m"} if type_ else {}, error_code=code
    )
    if header:
        response.headers = {"X-Amzn-ErrorType": header}
    return response


@pytest.mark.parametrize(
    ("answer", "why"),
    [
        (_answer(501, code="NotImplemented"), "501 NotImplemented"),
        (_answer(501), "501"),
        (_answer(500, "AmbiguousService", code="500"), "500 AmbiguousService"),
        (_answer(500, header="AmbiguousService"), "500 AmbiguousService"),
        (_answer(404, "UnknownService"), "404 UnknownService"),
        (
            _answer(400, "com.amazon.coral#UnknownOperationException"),
            "400 UnknownOperationException",
        ),
        (
            _answer(404, header="UnknownOperationException:http://internal"),
            "404 UnknownOperationException",
        ),
        (_answer(400, code="InvalidAction"), "400 InvalidAction"),
    ],
)
@pytest.mark.parametrize("fast", [False, True])
def test_an_answer_no_resend_can_change_ends_the_poll_at_once(sleeps, answer, why, fast):
    caller = _Caller(answer, _table("ACTIVE"))
    v = _run(_step(), caller, fast=fast)
    assert caller.sent == 1 and v.polls == 1 and sleeps == []
    assert not v.passed and v.poll_unmet and not v.poll_capped
    reason = f"poll ended: {why} cannot satisfy until $.Table.TableStatus in ['ACTIVE']"
    assert v.diffs[-1] == ("$", f"{reason} after 1 attempt(s)")


def test_an_unroutable_answer_after_progress_ends_the_poll_and_names_each_stop(sleeps):
    caller = _Caller(_table("CREATING"), _answer(501))
    v = _run(_step(), caller)
    assert caller.sent == 2 and v.poll_unmet and sleeps == [2.0]
    status = _run(_delete_wait(until_status=[400]), _Caller(_answer(501)))
    assert status.diffs[-1] == (
        "$",
        "poll ended: 501 cannot satisfy until_status [400] after 1 attempt(s)",
    )
    error = _run(_delete_wait(until_error=["ResourceNotFoundException"]), _Caller(_answer(501)))
    assert error.diffs[-1][1].startswith(
        "poll ended: 501 cannot satisfy until_error ['ResourceNotFoundException']"
    )


@pytest.mark.parametrize(
    "answer",
    [
        _answer(429, "ThrottlingException"),
        _answer(503, "ServiceUnavailable"),
        _answer(500, "InternalServerError"),
        _answer(400, "ThrottlingException", code="Throttling"),
        _answer(404, "ResourceNotFoundException"),
        _answer(400, "ValidationException"),
        _answer(403, "AccessDeniedException"),
        _table("CREATING"),
    ],
)
def test_a_throttle_or_a_state_still_settling_keeps_polling(sleeps, answer):
    caller = _Caller(answer, _table("ACTIVE"))
    v = _run(_step(), caller)
    assert v.passed and caller.sent == 2


def test_a_stop_condition_an_unroutable_answer_meets_is_met(sleeps):
    step = _delete_wait(until_status=[404])
    step["output"]["status"] = 404
    step["expect_status"] = 404
    v = _run(step, _Caller(_answer(404, "UnknownService")))
    assert not v.poll_unmet and v.polls == 1
    step = _delete_wait(until_error=["InvalidAction"])
    v = _run(step, _Caller(_answer(400, code="InvalidAction")))
    assert v.passed and not v.poll_unmet


@pytest.mark.parametrize(
    "poll",
    [
        {"path": "$.S", "until": ["A"], "max_attempts": 3},
        {**_poll(), "not_in": ["CREATING"]},
        {**_poll(), "until": []},
        {**_poll(), "until": "ACTIVE"},
        {**_poll(), "until": [{"a": 1}]},
        {**_poll(), "path": "$headers.x-status"},
        {**_poll(), "path": "Table.TableStatus"},
        {**_poll(), "max_attempts": 0},
        {**_poll(), "max_attempts": 2.5},
        {**_poll(), "delay": -1},
        {**_poll(), "max_attempts": 1001},
        {**_poll(), "delay": 1801},
        {**_poll(), "until_status": [404]},
        {"until_status": [], "max_attempts": 3, "delay": 1},
        {"until_status": [400, 404], "max_attempts": 3, "delay": 1},
        {"until_status": [99], "max_attempts": 3, "delay": 1},
        {"until_status": ["404"], "max_attempts": 3, "delay": 1},
        {"until_status": [404], "path": "$.S", "max_attempts": 3, "delay": 1},
        {"until_error": [], "max_attempts": 3, "delay": 1},
        {"until_error": [""], "max_attempts": 3, "delay": 1},
        {"until_error": ["QueueDoesNotExist:Sender"], "max_attempts": 3, "delay": 1},
        {"until_error": ["com.amazonaws.sqs#QueueDoesNotExist"], "max_attempts": 3, "delay": 1},
        {"until_error": ["X"], "fail_on": ["Y"], "max_attempts": 3, "delay": 1},
        {"max_attempts": 3, "delay": 1},
        {**_poll(), "fail_on": []},
        {**_poll(), "fail_on": [{"a": 1}]},
        ["$.S"],
    ],
)
def test_a_malformed_poll_is_a_fixture_defect_in_engine(poll):
    doc = {
        "schema": "sim2real-fixture/v3",
        "id": "x",
        "phases": [{"name": "task"}],
        "steps": [_step(poll=poll)],
    }
    assert "poll" in replayable_reason(doc)


def _doc(step):
    return {
        "schema": "sim2real-fixture/v3",
        "id": "x",
        "phases": [{"name": "task"}],
        "steps": [step],
    }


@pytest.mark.parametrize(
    "step",
    [
        _step(poll={**_poll(), "until": ["ACTIVE", 1, True], "delay": 0}),
        _step(poll={**_poll(), "fail_on": ["FAILED", "CREATE_FAILED"]}),
        _step(poll={**_poll(), "max_attempts": 900, "delay": 2}),
        _delete_wait(until_error=["ResourceNotFoundException"]),
        _delete_wait(until_status=[400]),
        _step(poll={"until_status": [200], "max_attempts": 3, "delay": 1}),
    ],
)
def test_a_well_formed_poll_is_accepted_by_engine(step):
    assert replayable_reason(_doc(step)) is None


def test_a_poll_longer_than_the_budget_is_a_fixture_defect():
    step = _step(poll={**_poll(), "max_attempts": 901, "delay": 2})
    assert "at most 1800 seconds" in replayable_reason(_doc(step))


def test_combining_stop_families_is_a_fixture_defect():
    for extra in ({"until_status": [200]}, {"until_error": ["X"]}):
        reason = replayable_reason(_doc(_step(poll={**_poll(), **extra})))
        assert "exactly one of" in reason


def test_fail_on_sharing_a_value_with_until_is_a_fixture_defect():
    reason = replayable_reason(_doc(_step(poll={**_poll(), "fail_on": ["ACTIVE"]})))
    assert "must not share a value" in reason


@pytest.mark.parametrize(
    ("operation", "read_only"),
    [
        ("DescribeTable", True),
        ("GetRole", True),
        ("ListQueues", True),
        ("HeadObject", True),
        ("BatchGetItem", True),
        ("Query", True),
        ("Scan", True),
        ("GetV2LoggingOptions", True),
        ("DeleteTable", False),
        ("CreateTable", False),
        ("PutItem", False),
        ("BatchWriteItem", False),
        ("StartExecution", False),
        ("Getaway", False),
        ("Listen", False),
        ("", False),
        (None, False),
    ],
)
def test_a_poll_on_an_operation_that_is_not_read_only_is_a_fixture_defect(operation, read_only):
    assert replay.read_only_operation(operation) is read_only
    reason = replayable_reason(_doc(_step(operation=operation)))
    assert (reason is None) is read_only
    if not read_only:
        assert "not a read-only operation" in reason


def _until_status(codes):
    return {"until_status": codes, "max_attempts": 2, "delay": 1}


def _until_error(codes):
    return {"until_error": codes, "max_attempts": 2, "delay": 1}


@pytest.mark.parametrize(
    ("over", "why"),
    [
        ({"output": {"status": 200, "body": {"Table": {"TableStatus": "CREATING"}}}}, "golden"),
        (
            {
                "output": {"status": 200, "body": {"Ready": 1}},
                "poll": {**_poll(), "path": "$.Ready", "until": [True]},
            },
            "golden",
        ),
        ({"expect_status": 404, "poll": _until_status([400])}, "graded status 404"),
        ({"poll": _until_status([404])}, "graded status 200"),
        (
            {"output": {"status": 204, "body": {}}, "poll": _until_status([200])},
            "graded status 204",
        ),
        ({"poll": _until_error(["NotFound"])}, "error status"),
        ({"expect_status": 200, "poll": _until_error(["NotFound"])}, "error status"),
    ],
)
def test_an_expectation_the_poll_can_never_reach_is_a_fixture_defect(over, why):
    assert why in replayable_reason(_doc(_step(**over)))


@pytest.mark.parametrize(
    "over",
    [
        {"output": {"status": 200, "body": {"Table": {"TableStatus": "{{status}}"}}}},
        {"output": {"status": 200, "body": {"Table": {}}}},
        {
            "match": {"mode": "shape"},
            "output": {"status": 200, "body": {"Table": {"TableStatus": "CREATING"}}},
        },
        {
            "match": {"mode": "golden", "ignore": ["$.Table.TableStatus"]},
            "output": {"status": 200, "body": {"Table": {"TableStatus": "CREATING"}}},
        },
        {
            "phase": "setup",
            "output": {"status": 200, "body": {"Table": {"TableStatus": "CREATING"}}},
        },
        {
            "output": {"status": 200, "body": {"N": 1}},
            "poll": {**_poll(), "path": "$.N", "until": [1.0]},
        },
    ],
)
def test_a_golden_the_poll_does_not_grade_against_until_is_accepted(over):
    assert replayable_reason(_doc(_step(**over))) is None


def test_until_is_read_before_fail_on():
    spec = {**_poll(), "fail_on": ["ACTIVE", "FAILED"]}
    assert replay._poll_outcome(spec, _table("ACTIVE")) == "met"
    assert replay._poll_outcome(spec, _table("FAILED")) == "failed"


def _listing(items, status=200):
    return _Response(status, {"Things": items} if items is not None else {})


def _list_step(output_body=None, **poll):
    return _step(
        operation="ListThings",
        output={"status": 200, "body": output_body if output_body is not None else {}},
        poll={"path": "$.Things", "max_attempts": 4, "delay": 2.0, **poll},
    )


def test_until_absent_waits_for_the_value_to_go(sleeps):
    step = _step(
        output={"status": 200, "body": {"Table": {}}},
        poll={"path": "$.Table.TableStatus", "until_absent": True, "max_attempts": 4, "delay": 2},
    )
    caller = _Caller(_table("DELETING"), _table("DELETING"), _Response(200, {"Table": {}}))
    v = _run(step, caller)
    assert v.passed and not v.poll_unmet and caller.sent == 3 and sleeps == [2, 2]
    nulled = _Caller(_table("DELETING"), _Response(200, {"Table": {"TableStatus": None}}))
    assert _run(step, nulled).passed and nulled.sent == 2


def test_until_absent_never_met_fails_with_its_reason(sleeps):
    step = _step(
        match={"mode": "shape"},
        poll={"path": "$.Table.TableStatus", "until_absent": True, "max_attempts": 3, "delay": 1},
    )
    v = _run(step, _Caller(_table("DELETING")))
    assert not v.passed and v.poll_unmet and v.polls == 3
    assert v.diffs == [("$.Table.TableStatus", "poll: still present after 3 attempt(s)")]


@pytest.mark.parametrize(
    "answer",
    [_answer(429, "ThrottlingException"), _answer(503), _answer(400, "ResourceNotFoundException")],
)
def test_an_answer_without_the_graded_status_never_meets_a_path_condition(sleeps, answer):
    for poll, settled in (
        ({"until_absent": True}, _listing(None)),
        ({"until_count": 0}, _listing([])),
    ):
        caller = _Caller(answer, settled)
        v = _run(_list_step(settled.body, **poll), caller)
        assert v.passed and caller.sent == 2
    v = _run(_list_step({"Things": []}, until_count=0), _Caller(answer))
    assert v.poll_unmet and v.diffs[-1] == (
        "$",
        f"poll: status {answer.status}, not the graded 200 after 4 attempt(s)",
    )


def test_until_present_waits_for_a_first_item(sleeps):
    step = _list_step({"Things": ["a"]}, path="$.Things[0]", until_present=True)
    caller = _Caller(_listing([]), _Response(200, {}), _listing(["a"]))
    v = _run(step, caller)
    assert v.passed and caller.sent == 3
    v = _run(step, _Caller(_listing([])))
    assert v.poll_unmet and v.diffs[-1] == ("$.Things[0]", "poll: still absent after 4 attempt(s)")


def test_until_count_zero_waits_for_an_empty_list(sleeps):
    caller = _Caller(_listing(["a", "b"]), _listing(["a"]), _listing([]))
    v = _run(_list_step({"Things": []}, until_count=0), caller)
    assert v.passed and caller.sent == 3 and v.polls == 3


def test_until_count_counts_an_absent_list_as_none_and_grades_the_answer(sleeps):
    # The poll stops on the absent list; the golden `[]` still grades it as a divergence.
    v = _run(_list_step({"Things": []}, until_count=0), _Caller(_listing(["a"]), _listing(None)))
    assert not v.poll_unmet and v.polls == 2 and not v.passed


def test_until_count_never_met_names_the_count(sleeps):
    v = _run(_list_step({"Things": []}, until_count=0), _Caller(_listing(["a", "b"])))
    assert not v.passed and v.poll_unmet
    assert v.diffs[-1] == ("$.Things", "poll: 2 item(s), not 0 after 4 attempt(s)")


def test_until_count_waits_for_a_number_of_items(sleeps):
    caller = _Caller(_listing(["a"]), _listing(["a", "b"]), _listing(["a", "b", "c"]))
    v = _run(_list_step({"Things": ["a", "b", "c"]}, until_count=3), caller)
    assert v.passed and caller.sent == 3


@pytest.mark.parametrize(
    ("value", "count"),
    [
        (None, 0),
        ("", 0),
        ({}, 0),
        ([], 0),
        ({"member": []}, 0),
        ({"member": {"RoleName": "a"}}, 1),
        ({"member": [{"RoleName": "a"}, {"RoleName": "b"}]}, 2),
        ({"RoleName": "a"}, 1),
        ([1, 2, 3], 3),
    ],
)
def test_a_list_is_counted_as_xml_and_json_carry_it(value, count):
    assert replay.listed_count(value) == count


def test_fast_replay_keeps_the_wall_budget_for_a_count(sleeps):
    step = _list_step({"Things": []}, until_count=0, delay=10.0)
    v = _run(step, _Caller(_listing(["a"])), fast=True)
    assert v.poll_unmet and set(sleeps) == {0.1} and sleeps.now == pytest.approx(30, abs=0.11)


def test_an_unroutable_answer_names_a_path_condition(sleeps):
    v = _run(_list_step({"Things": []}, until_count=0), _Caller(_answer(501)))
    assert v.diffs[-1] == (
        "$",
        "poll ended: 501 cannot satisfy until $.Things holds 0 after 1 attempt(s)",
    )


def _bound_doc(until_value, minted_from="arn:final"):
    """Step 1 mints ``thing``; step 2 polls until its list's first item is that binding."""
    create = _step(
        index=1,
        operation="CreateThing",
        output={"status": 200, "body": {}},
    )
    create.pop("poll")
    listing = _step(
        index=2,
        operation="ListThings",
        output={"status": 200, "body": {"Things": ["{{thing}}"]}},
        poll={"path": "$.Things[0]", "until": [until_value], "max_attempts": 4, "delay": 1},
    )
    return {
        "schema": "sim2real-fixture/v3",
        "id": "bound-until",
        "bindings": [
            {
                "name": "thing",
                "kind": "minted",
                "origin": {"phase": "task", "step": 1, "path": "$.N"},
            }
        ],
        "phases": [{"name": "task"}],
        "steps": [create, listing],
    }


def test_until_takes_a_value_from_a_binding(sleeps):
    doc = _bound_doc("{{thing}}")
    assert replayable_reason(doc) is None
    caller = _Caller(
        _Response(200, {"N": "arn:new"}),
        _listing(["arn:old"]),
        _listing(["arn:old"]),
        _listing(["arn:new"]),
    )
    verdicts = replay_fixture(doc, caller, "123456789012", "us-east-1")
    assert [v.passed for v in verdicts] == [True, True]
    assert verdicts[1].polls == 3


def test_an_unmet_bound_until_names_the_resolved_value(sleeps):
    caller = _Caller(_Response(200, {"N": "arn:new"}), _listing(["arn:old"]))
    verdicts = replay_fixture(_bound_doc("{{thing}}"), caller, "123456789012", "us-east-1")
    assert verdicts[1].diffs[-1] == ("$.Things[0]", "poll: not in ['arn:new'] after 4 attempt(s)")


def test_a_bound_until_resolves_an_epoch_binding_to_a_number(sleeps):
    spec = {"path": "$.N", "until": ["{{when}}"], "max_attempts": 1, "delay": 0}
    assert replay._resolved_poll(spec, {"when": 1700000000})["until"] == [1700000000]


def test_a_poll_without_bindings_is_sent_as_authored():
    spec = _poll()
    assert replay._resolved_poll(spec, {"x": "y"}) is spec


def test_a_bound_until_whose_binding_is_unminted_blocks_the_step(sleeps):
    step = _step(
        poll={**_poll(), "path": "$.Table.TableName", "until": ["{{name}}"]},
        output={"status": 200, "body": {}},
    )
    caller = _Caller(_table("ACTIVE"))
    v = _run(step, caller)
    assert v.blocked and v.blocked_reason == "poll: name" and caller.sent == 0


def test_a_teardown_poll_needing_what_a_failed_optional_step_never_minted_is_skipped(sleeps):
    step = _step(
        phase="teardown",
        poll={**_poll(), "path": "$.Table.TableName", "until": ["{{name}}"]},
    )
    v = _run_step(step, "teardown", _Caller(_table("ACTIVE")), {}, {}, never_created={"name"})
    assert v.skipped and v.passed


def test_a_golden_matching_a_bound_until_is_left_to_the_replay():
    assert replayable_reason(_bound_doc("{{thing}}")) is None
    doc = _bound_doc("{{thing}}")
    doc["steps"][1]["output"]["body"] = {"Things": ["arn:literal"]}
    assert replayable_reason(doc) is None


def test_a_fresh_uuid_in_until_is_a_fixture_defect():
    reason = replayable_reason(_bound_doc("{{$generated_uuid}}"))
    assert "{{$generated_uuid}}" in reason


@pytest.mark.parametrize(
    ("over", "why"),
    [
        (
            {
                "output": {"status": 200, "body": {"Table": {"TableStatus": "DELETING"}}},
                "poll": {**_poll(), "until": None, "until_absent": True},
            },
            "is not absent",
        ),
        (
            {
                "operation": "ListThings",
                "output": {"status": 200, "body": {"Things": ["a"]}},
                "poll": {"path": "$.Things", "until_count": 0, "max_attempts": 2, "delay": 1},
            },
            "holds 1 item(s), not poll.until_count 0",
        ),
    ],
)
def test_a_golden_a_path_condition_can_never_reach_is_a_fixture_defect(over, why):
    over["poll"] = {k: v for k, v in over["poll"].items() if v is not None}
    assert why in replayable_reason(_doc(_step(**over)))


def _authorize(**poll):
    return _step(
        service="verifiedpermissions",
        operation="IsAuthorized",
        output={"status": 200, "body": {"decision": "ALLOW"}},
        poll={"path": "$.decision", "until": ["ALLOW"], "max_attempts": 4, "delay": 1, **poll},
    )


def test_allow_non_read_lets_a_listed_side_effect_free_operation_poll(sleeps):
    step = _authorize(allow_non_read=True)
    assert replayable_reason(_doc(step)) is None
    assert replay.poll_may_resend(step)
    deny, allow = _Response(200, {"decision": "DENY"}), _Response(200, {"decision": "ALLOW"})
    caller = _Caller(deny, allow)
    v = _run(step, caller)
    assert v.passed and caller.sent == 2


@pytest.mark.parametrize(
    ("service", "operation", "list_key", "stop"),
    [
        ("glue", "SearchTables", "TableList", {"until_count": 2}),
        ("schemas", "SearchSchemas", "Schemas", {"until_present": True}),
    ],
)
def test_a_search_operation_polls_until_its_results_list(
    sleeps, service, operation, list_key, stop
):
    path = f"$.{list_key}" if "until_count" in stop else f"$.{list_key}[0]"
    step = _step(
        service=service,
        operation=operation,
        output={"status": 200, "body": {list_key: [{"Name": "a"}, {"Name": "b"}]}},
        match={"mode": "shape"},
        poll={"path": path, **stop, "max_attempts": 4, "delay": 1, "allow_non_read": True},
    )
    assert replayable_reason(_doc(step)) is None
    found = _Response(200, {list_key: [{"Name": "a"}, {"Name": "b"}]})
    caller = _Caller(_Response(200, {list_key: []}), found)
    v = _run(step, caller)
    assert v.passed and caller.sent == 2


@pytest.mark.parametrize(
    ("step", "why"),
    [
        (_authorize(), "not a read-only operation"),
        (_authorize(allow_non_read=False), "must be true"),
        (_step(poll={**_poll(), "allow_non_read": True}), "without a read verb"),
        (
            _step(operation="DeleteTable", poll={**_poll(), "allow_non_read": True}),
            "not one of the side-effect-free operations",
        ),
        (
            {**_authorize(allow_non_read=True), "service": "dynamodb"},
            "not one of the side-effect-free operations",
        ),
    ],
)
def test_allow_non_read_is_a_closed_list_in_engine(step, why):
    assert why in replayable_reason(_doc(step))
    assert not replay.poll_may_resend(step) or why == "must be true"


_PATH_POLL = {"path": "$.Things", "max_attempts": 3, "delay": 1}


@pytest.mark.parametrize(
    "poll",
    [
        {**_PATH_POLL, "until_absent": False},
        {**_PATH_POLL, "until_absent": 1},
        {**_PATH_POLL, "until_present": "yes"},
        {**_PATH_POLL, "until_count": -1},
        {**_PATH_POLL, "until_count": "0"},
        {**_PATH_POLL, "until_count": 1.5},
        {**_PATH_POLL, "until_count": True},
        {"until_absent": True, "max_attempts": 3, "delay": 1},
        {"until_count": 0, "max_attempts": 3, "delay": 1},
        {**_PATH_POLL, "until_absent": True, "fail_on": ["X"]},
        {**_PATH_POLL, "until_count": 0, "fail_on": ["X"]},
        {**_PATH_POLL, "until_absent": True, "until_count": 0},
        {**_PATH_POLL, "until_present": True, "until": ["A"]},
        {**_PATH_POLL, "until_count": 0, "until_status": [200]},
        {**_PATH_POLL, "until_count": 0, "path": "Things"},
    ],
)
def test_a_malformed_path_condition_is_a_fixture_defect_in_engine(poll):
    step = _step(operation="ListThings", output={"status": 200, "body": {}}, poll=poll)
    assert "poll" in replayable_reason(_doc(step))


@pytest.mark.parametrize(
    "poll",
    [
        {**_PATH_POLL, "until_absent": True},
        {**_PATH_POLL, "until_present": True},
        {**_PATH_POLL, "until_count": 0},
        {**_PATH_POLL, "until_count": 3},
        {**_PATH_POLL, "until": ["{{thing}}", "x"], "fail_on": ["{{other}}"]},
    ],
)
def test_a_well_formed_path_condition_is_accepted_by_engine(poll):
    step = _step(operation="ListThings", output={"status": 200, "body": {}}, poll=poll)
    assert replayable_reason(_doc(step)) is None


def test_a_paged_golden_is_not_counted_against_until_count():
    paginate = {"input_token": "T", "output_token": "N", "items": "$.Things", "max_pages": 3}
    step = _step(
        operation="ListThings",
        output={"status": 200, "body": {"Things": ["a", "b"]}},
        poll={"path": "$.Things", "until_count": 1, "max_attempts": 2, "delay": 1},
        paginate=paginate,
    )
    assert replay.poll_golden_defect(step) is None


def _run_cap(step, caller, cap, fast=False):
    return _run_step(step, "task", caller, {}, {}, fast=fast, poll_cap_s=cap)


@pytest.mark.parametrize(
    ("max_attempts", "delay", "cap", "sends"),
    [
        (6, 2.0, None, 6),
        (6, 2.0, 5, 3),
        (6, 2.0, 9.9, 5),
        (6, 2.0, 10, 6),
        (6, 2.0, 100, 6),
        (6, 10.0, 5, 1),
        (6, 0, 5, 6),
    ],
)
def test_the_cap_holds_the_sends_so_the_wall_budget_fits(max_attempts, delay, cap, sends):
    spec = {**_poll(), "max_attempts": max_attempts, "delay": delay}
    assert poll_attempts(spec, cap) == sends
    assert (sends - 1) * delay <= (cap or max_attempts * delay)
    if cap and sends < max_attempts:
        assert sends * delay > cap, "one more send would still fit the cap"


@pytest.mark.parametrize("fast", [False, True])
def test_a_capped_poll_still_waiting_fails_as_capped_first(sleeps, fast):
    caller = _Caller(_table("CREATING"))
    v = _run_cap(_step(), caller, cap=5, fast=fast)
    assert not v.passed and v.poll_unmet and v.poll_capped
    assert caller.sent == v.polls and sleeps.now == pytest.approx(4.0, abs=0.11)
    assert v.diffs[0] == ("$", "poll capped at 5s")
    sends = f"after {v.polls} attempt(s)"
    assert v.diffs[-1] == ("$.Table.TableStatus", f"poll: not in ['ACTIVE'] {sends}")
    assert v.diff_details[0]["reason"] == "poll capped at 5s"
    assert v.to_dict()["poll_capped"] is True


def test_a_poll_within_the_cap_is_graded_as_uncapped(sleeps):
    v = _run_cap(_step(match={"mode": "shape"}), _Caller(_table("CREATING")), cap=100)
    assert v.poll_unmet and not v.poll_capped and v.polls == 6
    assert v.diffs == [("$.Table.TableStatus", "poll: not in ['ACTIVE'] after 6 attempt(s)")]
    assert "poll_capped" not in v.to_dict()


def test_a_capped_poll_ending_for_its_own_reason_is_not_capped(sleeps):
    v = _run_cap(_step(), _Caller(_table("CREATING"), _table("ACTIVE")), cap=5)
    assert v.passed and not v.poll_capped
    failing = _step(poll={**_poll(), "fail_on": ["FAILED"]})
    v = _run_cap(failing, _Caller(_table("FAILED")), cap=5)
    assert v.poll_unmet and not v.poll_capped
    v = _run_cap(_step(), _Caller(_Response(None, None, transport_error="refused")), cap=5)
    assert not v.poll_capped
    v = _run_cap(_step(), _Caller(_Response(501, {})), cap=5)
    assert v.poll_unmet and not v.poll_capped and v.polls == 1


def test_an_optional_capped_step_passes_and_is_counted(sleeps):
    v = _run_cap(_step(optional=True), _Caller(_table("CREATING")), cap=5)
    assert v.passed and v.poll_capped
    assert score_verdicts([v])["poll_capped"] == 1


def _doc_cap():
    return {
        "schema": "sim2real-fixture/v3",
        "id": "ddb-wait",
        "bindings": [],
        "phases": [{"name": "task"}],
        "steps": [_step()],
    }


def test_replay_documents_passes_the_cap_and_the_score_counts_it(sleeps):
    outcomes = replay_documents(
        [("ddb-wait", _doc_cap())],
        _Caller(_table("CREATING")),
        "123456789012",
        "us-east-1",
        poll_cap_s=5,
    )
    assert outcomes[0].score["poll_capped"] == 1 and outcomes[0].score["failed"] == 1
    assert outcomes[0].verdicts[0].to_dict()["poll_capped"] is True


def test_no_cap_by_default(sleeps):
    verdicts = replay_fixture(_doc_cap(), _Caller(_table("CREATING")), "123456789012", "us-east-1")
    assert verdicts[0].polls == 6 and not verdicts[0].poll_capped
    assert score_verdicts(verdicts)["poll_capped"] == 0


@pytest.mark.parametrize("cap", [0, -1, True, "5", float("inf"), float("nan")])
def test_a_cap_that_is_not_a_positive_number_is_refused(cap):
    with pytest.raises(ValueError, match="poll_cap_s"):
        replay_fixture(_doc_cap(), _Caller(_table("ACTIVE")), "1", "r", poll_cap_s=cap)
    with pytest.raises(ValueError, match="poll_cap_s"):
        replay_documents([("x", _doc_cap())], _Caller(_table("ACTIVE")), "1", "r", poll_cap_s=cap)


class _Emulator(_Caller):
    """A caller with an emulator endpoint."""

    endpoint = "http://127.0.0.1:1"


def _plain(index=1, phase="task", **over):
    step = _step(index=index, phase=phase, **over)
    del step["poll"]
    return step


def _doc_budget(*steps):
    return {
        "schema": "sim2real-fixture/v3",
        "id": "budget",
        "bindings": [],
        "phases": [{"name": "setup"}, {"name": "task"}, {"name": "teardown"}],
        "steps": list(steps),
    }


def _replay(doc, caller, budget_s=FIXTURE_BUDGET_S):
    return replay_fixture(doc, caller, "123456789012", "us-east-1", budget_s=budget_s)


def _assert_spent_at(verdicts, at, budget_s):
    spent = verdicts[at]
    assert spent.timed_out and not spent.passed and not spent.blocked
    assert spent.diffs == [("$", f"wire fidelity test budget {budget_s:g}s spent")]
    assert spent.to_dict()["timed_out"] is True
    for later in verdicts[at + 1 :]:
        assert later.blocked and later.blocked_reason == BUDGET_SPENT_BLOCKED


def test_a_delay_before_past_the_budget_is_not_slept_and_blocks_the_rest(sleeps):
    caller = _Caller(_table("ACTIVE"))
    doc = _doc_budget(
        _plain(1, "setup"),
        _plain(2, delay_before=700),
        _plain(3),
        _plain(4, "teardown"),
    )
    verdicts = _replay(doc, caller, budget_s=600)
    assert [v.passed for v in verdicts[:1]] == [True]
    _assert_spent_at(verdicts, 1, 600)
    assert caller.sent == 1, "nothing is sent once the budget is spent, teardown included"
    assert sleeps == []


def test_retry_gaps_spend_the_budget(sleeps):
    caller = _Caller(_Response(503, {}))
    step = _plain(1, retry_on_status=[503], retry_max=10, retry_delay=100)
    verdicts = _replay(_doc_budget(step, _plain(2, "teardown")), caller, budget_s=250)
    _assert_spent_at(verdicts, 0, 250)
    assert sleeps == [100, 100], "each retry gap is waited in full until the next would cross it"


def test_a_poll_spends_the_budget(sleeps):
    caller = _Caller(_table("CREATING"))
    step = _step(poll={**_poll(), "max_attempts": 100, "delay": 30.0})
    verdicts = _replay(_doc_budget(step, _plain(2, "teardown")), caller, budget_s=100)
    _assert_spent_at(verdicts, 0, 100)
    assert sleeps == [30.0, 30.0, 30.0]


def test_a_fixture_within_its_budget_waits_every_authored_wait_in_full(sleeps):
    caller = _Caller(_Response(503, {}), _table("ACTIVE"), _table("CREATING"), _table("ACTIVE"))
    doc = _doc_budget(
        _plain(1, delay_before=30, retry_on_status=[503], retry_delay=20),
        _step(index=2, poll={**_poll(), "delay": 10.0}),
    )
    verdicts = _replay(doc, caller)
    assert [v.passed for v in verdicts] == [True, True]
    assert not any(v.timed_out for v in verdicts)
    assert sleeps == [30, 20, 10.0]


def test_no_budget_sets_no_bound(sleeps):
    verdicts = _replay(_doc_budget(_plain(1, delay_before=7200)), _Caller(_table("ACTIVE")), None)
    assert verdicts[0].passed and sleeps == [7200]


def test_the_outcome_and_score_count_a_timed_out_fixture_as_failed(sleeps):
    docs = [
        ("slow", _doc_budget(_plain(1, delay_before=700), _plain(2, "teardown"))),
        ("quick", _doc_budget(_plain(1))),
    ]
    outcomes = replay_documents(docs, _Emulator(_table("ACTIVE")), "123456789012", "us-east-1")
    slow, quick = outcomes
    assert slow.timed_out and not quick.timed_out
    assert slow.score["timed_out"] == 1 and slow.score["failed"] == 2
    assert not slow.passed and quick.passed


@pytest.mark.parametrize("caller_type", [_Emulator, _Caller])
def test_an_explicit_budget_applies_on_any_caller(sleeps, caller_type):
    doc = _doc_budget(_plain(1, delay_before=700))
    verdicts = _replay(doc, caller_type(_table("ACTIVE")), budget_s=100)
    assert verdicts[0].timed_out and sleeps == []
    outcomes = replay_documents(
        [("x", doc)], caller_type(_table("ACTIVE")), "1", "us-east-1", budget_s=100
    )
    assert outcomes[0].timed_out


@pytest.mark.parametrize("bad", [0, -1, float("inf"), float("nan"), True, "600"])
def test_a_budget_that_is_not_a_positive_number_is_refused(bad):
    with pytest.raises(ValueError, match="budget_s"):
        replay_fixture(_doc_budget(_plain(1)), _Caller(), "123456789012", "us-east-1", budget_s=bad)
    with pytest.raises(ValueError, match="budget_s"):
        replay_documents([], _Caller(), "123456789012", "us-east-1", budget_s=bad)


class _Caller_excludes:
    def __init__(self, body):
        self._body = body

    def reset(self, path):
        return None

    def fire(self, service, step, body):
        return StepResponse(200, self._body, {}, None)


def _doc_excludes(policy):
    return {
        "schema": "sim2real-fixture/v3",
        "id": "f",
        "bindings": [{"name": "name", "kind": "input", "pinned": 'a"b'}],
        "phases": [{"name": "task", "kind": "script"}],
        "steps": [
            {
                "index": 1,
                "phase": "task",
                "service": "sqs",
                "operation": "ListQueues",
                "region": "us-east-1",
                "input": {"method": "POST", "path": "/", "headers": {}, "body": {}},
                "output": {"status": 200, "body": {}},
                "match": {"mode": "golden", "overrides": [{"path": "$.L", "policy": policy}]},
            }
        ],
    }


def _passes(doc, body) -> bool:
    return replay_fixture(doc, _Caller_excludes(body), account="1", region="us-east-1")[0].passed


def test_an_excluded_element_resolves_its_placeholders():
    doc = _doc_excludes('shape:array-excludes:[{"Name": "{{name}}"}]')
    assert replayable_reason(doc) is None
    assert _passes(doc, {"L": [{"Name": "other"}]})
    assert _passes(doc, {"K": 1})
    assert not _passes(doc, {"L": [{"Name": 'a"b'}]})


def test_a_malformed_argument_makes_the_fixture_unreplayable():
    assert "non-empty JSON array" in replayable_reason(_doc_excludes("shape:array-excludes:[]"))


def _verdict(doc, body):
    return replay_fixture(doc, _Caller_excludes(body), account="1", region="us-east-1")[0]


def test_an_unbound_name_blocks_the_step_rather_than_excluding_nothing():
    doc = _doc_excludes('shape:array-excludes:[{"Name": "{{deleted}}"}]')
    doc["bindings"].append(
        {"name": "deleted", "kind": "minted", "origin": {"phase": "task", "step": 9, "path": "$.N"}}
    )
    assert replayable_reason(doc) is None
    v = _verdict(doc, {"L": [{"Name": "{{deleted}}"}]})
    assert v.blocked and not v.passed and "deleted" in v.blocked_reason


def test_an_unbound_name_does_not_block_a_step_graded_on_status_alone():
    doc = _doc_excludes('shape:array-excludes:[{"Name": "{{deleted}}"}]')
    doc["steps"][0]["match"]["mode"] = "status-only"
    v = _verdict(doc, {"L": []})
    assert v.passed and not v.blocked


def test_a_fresh_uuid_in_the_denylist_makes_the_fixture_unreplayable():
    doc = _doc_excludes('shape:array-excludes:[{"Name": "{{$generated_uuid}}"}]')
    assert "generated_uuid" in replayable_reason(doc)


class _Caller_az:
    def __init__(self, body):
        self._body = body
        self.sent = []

    def reset(self, path):
        return None

    def fire(self, service, step, body):
        self.sent.append(body)
        return StepResponse(200, self._body, {}, None)


def _doc_az(request_body, golden_body, overrides=()):
    return {
        "schema": "sim2real-fixture/v3",
        "id": "f",
        "bindings": [{"name": "account", "kind": "env"}, {"name": "region", "kind": "env"}],
        "phases": [{"name": "task", "kind": "script"}],
        "steps": [
            {
                "index": 1,
                "phase": "task",
                "service": "ec2",
                "operation": "CreateCapacityReservation",
                "region": "us-west-2",
                "input": {"method": "POST", "path": "/", "headers": {}, "body": request_body},
                "output": {"status": 200, "body": golden_body},
                "match": {"mode": "golden", "overrides": list(overrides)},
            }
        ],
    }


def test_the_zone_belongs_to_the_target_region():
    assert availability_zone("us-east-1") == "us-east-1a"
    assert availability_zone("eu-west-1").startswith("eu-west-1")


def test_a_request_s_zone_follows_the_target_region():
    doc = _doc_az({"AvailabilityZone": "{{az}}"}, {"AvailabilityZone": "{{az}}"})
    for region in ("us-east-1", "us-west-2"):
        caller = _Caller_az({"AvailabilityZone": f"{region}a"})
        verdict = replay_fixture(doc, caller, account="1", region=region)[0]
        assert caller.sent[0]["AvailabilityZone"] == f"{region}a"
        assert verdict.passed, verdict.diffs


def test_a_regex_policy_resolves_the_zone():
    policy = {"path": "$.Zone", "policy": "shape:regex:^{{az}}$"}
    doc = _doc_az({}, {"Zone": "x"}, [policy])
    assert replay_fixture(doc, _Caller_az({"Zone": "us-east-1a"}), account="1", region="us-east-1")[
        0
    ].passed
    assert not replay_fixture(
        doc, _Caller_az({"Zone": "us-west-2a"}), account="1", region="us-east-1"
    )[0].passed


JSON_HEADERS = {"Content-Type": "application/x-amz-json-1.1"}


PEM = '-----BEGIN CERTIFICATE REQUEST-----\nMIIB"x\\y\n-----END CERTIFICATE REQUEST-----\n'


class _Response_transforms:
    def __init__(self, body):
        self.status, self.body, self.headers = 200, body, {}
        self.transport_error = None


class _Caller_transforms:
    def __init__(self, answers):
        self.answers, self.sent = answers, []

    def reset(self):
        return None

    def fire(self, service, step, body):
        self.sent.append((step["operation"], copy.deepcopy(body)))
        return _Response_transforms(self.answers.get(step["operation"], {}))


def _step_transforms(index, phase, operation, body):
    return {
        "index": index,
        "phase": phase,
        "service": "acm-pca",
        "region": "{{region}}",
        "operation": operation,
        "input": {"method": "POST", "path": "/", "headers": JSON_HEADERS, "body": body},
        "output": {"status": 200, "body": {}},
        "match": {"mode": "status-only"},
    }


def _doc_transforms(transforms: dict[str, dict | None], body: dict) -> dict:
    return {
        "schema": "sim2real-fixture/v3",
        "id": "pca-csr",
        "scenario": "s",
        "task": "t",
        "metadata": {"source": "test", "service": "acm-pca"},
        "bindings": [
            {"name": "region", "kind": "env"},
            *(
                {
                    "name": name,
                    "kind": "minted",
                    "origin": {"phase": "setup", "step": 1, "path": "$.Csr"},
                    **({"transform": transform} if transform else {}),
                }
                for name, transform in transforms.items()
            ),
        ],
        "phases": [{"name": "setup", "kind": "script"}, {"name": "task", "kind": "script"}],
        "steps": [
            _step_transforms(1, "setup", "GetCertificateAuthorityCsr", {}),
            _step_transforms(2, "task", "IssueCertificate", body),
        ],
    }


def _sent(doc) -> dict:
    caller = _Caller_transforms({"GetCertificateAuthorityCsr": {"Csr": PEM}})
    replay_fixture(doc, caller, "123456789012", "us-west-2")
    return caller.sent[-1][1]


def test_base64_sends_the_pem_text_as_a_blob():
    body = _sent(_doc_transforms({"csr": {"op": "base64"}}, {"Csr": "{{csr}}"}))
    assert base64.b64decode(body["Csr"]).decode() == PEM


def test_json_escape_fits_the_value_inside_a_json_string_member():
    doc = _doc_transforms(
        {"key": {"op": "json_escape"}}, {"SecretString": '{"PrivateKey":"{{key}}"}'}
    )
    body = _sent(doc)
    assert json.loads(body["SecretString"]) == {"PrivateKey": PEM}


def test_two_bindings_at_one_origin_send_the_value_raw_and_reshaped():
    doc = _doc_transforms(
        {"csr": None, "csr_b64": {"op": "base64"}},
        {"Raw": "{{csr}}", "Blob": "{{csr_b64}}"},
    )
    body = _sent(doc)
    assert body["Raw"] == PEM
    assert base64.b64decode(body["Blob"]).decode() == PEM


def test_after_last_and_an_unknown_or_absent_transform_are_unchanged():
    assert _apply_binding_transform({"op": "after_last"}, "/hostedzone/Z1") == "Z1"
    assert _apply_binding_transform({"op": "after_last", "sep": ":"}, "a:b:c") == "c"
    assert _apply_binding_transform({"op": "rot13"}, "abc") == "abc"
    assert _apply_binding_transform(None, "abc") == "abc"
    assert _apply_binding_transform({"op": "base64"}, 7) == 7  # a `type: json` number
    assert _apply_binding_transform({"op": "base64"}, ["a"]) == ["a"]
    assert _apply_binding_transform({"op": "base64"}, "a") == "YQ=="  # a `type: json` string too


JSON = {"content-type": "application/json"}


class _StubCaller_bodiless:
    def __init__(self, headers: dict, status: int):
        self._r = StepResponse(status, {}, headers, None)

    def fire(self, service, step, body):
        return self._r


def _step_bodiless(status: int, expect_status: int | None = None) -> dict:
    step = {
        "index": 1,
        "phase": "task",
        "service": "apigateway",
        "operation": "DeleteRoute",
        "input": {"method": "DELETE", "path": "/v2/apis/a1/routes/r1"},
        "output": {
            "status": status,
            "body": {},
            "headers": {**JSON, "content-length": "<shaped-not-asserted>"},
        },
        "match": {
            "mode": "golden",
            "overrides": [{"path": "$headers.content-length", "policy": "shape:regex:^.+$"}],
        },
    }
    if expect_status is not None:
        step["expect_status"] = expect_status
    return step


def _run_bodiless(step: dict, headers: dict, status: int):
    return _run_step(step, "task", _StubCaller_bodiless(headers, status), {}, {})


@pytest.mark.parametrize("headers", [JSON, {**JSON, "content-length": "0"}])
def test_a_204_passes_with_or_without_content_length(headers):
    v = _run_bodiless(_step_bodiless(204, expect_status=204), headers, 204)
    assert v.passed is True and v.diffs == []


def test_a_304_passes_with_the_200_length_or_none():
    for headers in (JSON, {**JSON, "content-length": "512"}):
        v = _run_bodiless(_step_bodiless(304, expect_status=304), headers, 304)
        assert v.passed is True and v.diffs == []


def test_a_200_still_requires_the_recorded_content_length():
    v = _run_bodiless(_step_bodiless(200), JSON, 200)
    assert v.passed is False
    assert v.diffs == [("$headers.content-length", "missing")]


def test_the_other_headers_of_a_204_are_still_graded():
    v = _run_bodiless(_step_bodiless(204, expect_status=204), {}, 204)
    assert v.passed is False
    assert v.diffs == [("$headers.content-type", "missing")]


class _RecordingCaller:
    """Records every fired step; echoes the request body as the response body."""

    def __init__(self, response_body=None):
        self.fired: list[tuple[dict, object]] = []
        self._response_body = response_body
        self.endpoint = ""

    def reset(self, path):
        return None

    def fire(self, service, step, body):
        self.fired.append((step, copy.deepcopy(body)))
        resp = self._response_body if self._response_body is not None else body
        return StepResponse(200, resp, {}, None)


def _step_generated(index, path, body, golden):
    return {
        "index": index,
        "phase": "task",
        "service": "lambda",
        "operation": "Op",
        "region": "us-west-2",
        "input": {"method": "POST", "path": path, "headers": {}, "body": body},
        "output": {"status": 200, "body": golden},
        "match": {"mode": "golden"},
    }


def _doc_generated(bindings, steps):
    return {
        "schema": "sim2real-fixture/v3",
        "id": "fx",
        "bindings": bindings,
        "phases": [{"name": "task", "kind": "script"}],
        "steps": steps,
    }


_NAME = {"name": "layer", "kind": "generated", "generator": "name", "prefix": "sp-layer-"}


def _two_step_name_doc():
    return _doc_generated(
        [_NAME],
        [
            _step_generated(
                1,
                "/layers/{{layer}}/versions",
                {"LayerName": "{{layer}}"},
                {"LayerName": "{{layer}}"},
            ),
            _step_generated(
                2, "/layers/{{$urlencode:layer}}", {"Name": "{{layer:1}}"}, {"Name": "{{layer}}"}
            ),
        ],
    )


def test_name_generated_once_per_replay_and_fresh_across_replays():
    names = []
    for _ in range(2):
        caller = _RecordingCaller()
        verdicts = replay_fixture(_two_step_name_doc(), caller, "123456789012", "us-west-2")
        assert all(v.passed for v in verdicts), [v.diffs for v in verdicts]
        (s1, b1), (s2, b2) = caller.fired
        name = b1["LayerName"]
        assert s1["input"]["path"] == f"/layers/{name}/versions"
        assert s2["input"]["path"] == f"/layers/{name}"
        assert b2["Name"] == name
        assert verdicts[0].expected_body == {"LayerName": name}
        names.append(name)
    assert names[0] != names[1]


def test_name_generator_shape():
    name = replay_mod._generate("fx", _NAME)
    assert re.fullmatch(r"sp-layer-[0-9a-f]{8}", name)
    odd = replay_mod._generate("fx", {**_NAME, "suffix_length": 5})
    assert re.fullmatch(r"sp-layer-[0-9a-f]{5}", odd)


def test_epoch_offset_and_numeric_substitution_in_body_and_golden(monkeypatch):
    monkeypatch.setattr(replay_mod.time, "time", lambda: 1_700_000_000.7)
    doc = _doc_generated(
        [
            {"name": "end", "kind": "generated", "generator": "epoch", "offset_seconds": -3600},
            {
                "name": "start_ms",
                "kind": "generated",
                "generator": "epoch",
                "offset_seconds": -604800,
                "unit": "ms",
            },
        ],
        [
            _step_generated(
                1,
                "/v2/export-jobs",
                {"Range": {"End": "{{end}}", "Start": "{{start_ms}}"}, "Label": "at-{{end}}"},
                {"Range": {"End": "{{end}}", "Start": "{{start_ms}}"}},
            )
        ],
    )
    caller = _RecordingCaller()
    (v,) = replay_fixture(doc, caller, "123456789012", "us-west-2")
    ((_, body),) = caller.fired
    assert body["Range"]["End"] == 1_700_000_000 - 3600
    assert type(body["Range"]["End"]) is int
    assert body["Range"]["Start"] == 1_700_000_000_700 - 604_800_000
    assert body["Label"] == f"at-{1_700_000_000 - 3600}"  # embedded: still a string
    assert v.passed and v.expected_body["Range"]["End"] == 1_700_000_000 - 3600


def test_echoed_number_mismatch_is_still_a_diff(monkeypatch):
    monkeypatch.setattr(replay_mod.time, "time", lambda: 1_700_000_000.0)
    doc = _doc_generated(
        [{"name": "end", "kind": "generated", "generator": "epoch", "offset_seconds": 0}],
        [_step_generated(1, "/", {"End": "{{end}}"}, {"End": "{{end}}"})],
    )
    (v,) = replay_fixture(doc, _RecordingCaller({"End": 1}), "1", "us-west-2")
    assert not v.passed and v.diffs


def _utc(*parts) -> int:
    return int(datetime(*parts, tzinfo=UTC).timestamp())


_NOW = _utc(2026, 10, 7, 12, 34, 56) + 0.789


@pytest.mark.parametrize(
    "extra, value",
    [
        ({"format": "iso8601", "offset_seconds": -3600}, "2026-10-07T11:34:56Z"),
        ({"format": "iso8601", "unit": "ms"}, "2026-10-07T12:34:56.789Z"),
        ({"format": "iso8601", "align": "hour"}, "2026-10-07T12:00:00Z"),
        ({"format": "iso8601", "align": "minute"}, "2026-10-07T12:34:00Z"),
        ({"align": "day"}, _utc(2026, 10, 7)),
        ({"align": "month"}, _utc(2026, 10, 1)),
        ({"align": "month", "offset_months": 3}, _utc(2027, 1, 1)),
        ({"align": "month", "offset_months": -10}, _utc(2025, 12, 1)),
        ({"align": "month", "unit": "ms"}, _utc(2026, 10, 1) * 1000),
        ({"format": "date"}, "2026-10-07"),
        ({"format": "date", "unit": "ms"}, "2026-10-07"),
        ({"format": "date", "offset_seconds": -7 * 86400}, "2026-09-30"),
        ({"format": "date", "offset_seconds": 12 * 3600}, "2026-10-08"),
        ({"format": "date", "align": "month"}, "2026-10-01"),
        ({"format": "year-month"}, "2026-10"),
        ({"format": "year-month", "offset_months": -10}, "2025-12"),
        ({"format": "year-month", "offset_months": 3}, "2027-01"),
    ],
)
def test_epoch_format_align_and_calendar_months(monkeypatch, extra, value):
    monkeypatch.setattr(replay_mod.time, "time", lambda: _NOW)
    b = {"name": "t", "kind": "generated", "generator": "epoch", "offset_seconds": 0, **extra}
    assert replay_mod._generate("fx", b) == value


def test_offset_months_clamps_the_day_to_the_target_month(monkeypatch):
    monkeypatch.setattr(replay_mod.time, "time", lambda: float(_utc(2026, 1, 31)))
    b = {"name": "t", "kind": "generated", "generator": "epoch", "offset_seconds": 0}
    assert replay_mod._generate("fx", {**b, "offset_months": 1}) == _utc(2026, 2, 28)


def test_an_iso8601_value_substitutes_as_a_string_and_url_encodes(monkeypatch):
    monkeypatch.setattr(replay_mod.time, "time", lambda: _NOW)
    b = {"name": "t", "kind": "generated", "generator": "epoch", "offset_seconds": 0}
    doc = _doc_generated(
        [{**b, "format": "iso8601"}],
        [_step_generated(1, "/p?startTime={{$urlencode:t}}", {"At": "{{t}}"}, {"At": "{{t}}"})],
    )
    caller = _RecordingCaller()
    (v,) = replay_fixture(doc, caller, "1", "us-west-2")
    ((step, body),) = caller.fired
    assert body == {"At": "2026-10-07T12:34:56Z"}
    assert step["input"]["path"] == "/p?startTime=2026-10-07T12%3A34%3A56Z"
    assert v.passed


def test_date_formats_substitute_as_strings_in_bodies_and_paths(monkeypatch):
    monkeypatch.setattr(replay_mod.time, "time", lambda: _NOW)
    b = {"kind": "generated", "generator": "epoch", "offset_seconds": 0}
    doc = _doc_generated(
        [
            {**b, "name": "day", "format": "date", "offset_seconds": -86400},
            {**b, "name": "month", "format": "year-month", "offset_months": -2},
        ],
        [
            _step_generated(
                1,
                "/p?on={{day}}",
                {"timePeriod": {"start": "{{month}}", "end": "{{day}}"}},
                {"echo": "{{month}}"},
            )
        ],
    )
    caller = _RecordingCaller({"echo": "2026-08"})
    (v,) = replay_fixture(doc, caller, "1", "us-west-2")
    ((step, body),) = caller.fired
    assert body == {"timePeriod": {"start": "2026-08", "end": "2026-10-06"}}
    assert step["input"]["path"] == "/p?on=2026-10-06"
    assert v.passed


@pytest.mark.parametrize(
    "binding, needle",
    [
        ({"name": "x", "kind": "generated"}, "generator"),
        ({"name": "x", "kind": "generated", "generator": "uuid7"}, "uuid7"),
        ({"name": "x", "kind": "generated", "generator": "name"}, "prefix"),
        (
            {
                "name": "x",
                "kind": "generated",
                "generator": "name",
                "prefix": "p",
                "suffix_length": 0,
            },
            "suffix_length",
        ),
        ({"name": "x", "kind": "generated", "generator": "epoch"}, "offset_seconds"),
        (
            {
                "name": "x",
                "kind": "generated",
                "generator": "epoch",
                "offset_seconds": 0,
                "unit": "h",
            },
            "unit",
        ),
        (
            {"name": "x", "kind": "generated", "generator": "epoch", "offset_seconds": 0}
            | {"format": "rfc822"},
            "format",
        ),
        (
            {"name": "x", "kind": "generated", "generator": "epoch", "offset_seconds": 0}
            | {"align": "week"},
            "align",
        ),
        (
            {"name": "x", "kind": "generated", "generator": "epoch", "offset_seconds": 0}
            | {"offset_months": 1.5},
            "offset_months",
        ),
    ],
)
def test_malformed_generated_binding_fails_loud(binding, needle):
    doc = _doc_generated([binding], [_step_generated(1, "/", {}, {})])
    with pytest.raises(InvalidBinding) as exc:
        replay_fixture(doc, _RecordingCaller(), "1", "us-west-2")
    msg = str(exc.value)
    assert "'fx'" in msg and "'x'" in msg and needle in msg
    assert needle in replayable_reason(doc)
    (outcome,) = replay_documents([("fx", doc)], _RecordingCaller(), "1", "us-west-2")
    assert outcome.unreplayable and "'x'" in outcome.unreplayable


def test_fixture_without_generated_bindings_replays_as_before():
    doc = _doc_generated(
        [
            {"name": "account", "kind": "env"},
            {"name": "region", "kind": "env"},
            {"name": "fn", "kind": "input", "pinned": "my-fn"},
        ],
        [
            _step_generated(
                1,
                "/functions/{{fn}}",
                {
                    "Arn": "arn:aws:lambda:{{region}}:{{account}}:function:{{fn:2}}",
                    "N": "{{fn}}",
                    "Raw": 5,
                },
                {"N": "{{fn}}"},
            )
        ],
    )
    caller = _RecordingCaller()
    (v,) = replay_fixture(doc, caller, "123456789012", "us-west-2")
    ((step, body),) = caller.fired
    assert step["input"]["path"] == "/functions/my-fn"
    assert body == {
        "Arn": "arn:aws:lambda:us-west-2:123456789012:function:my-fn",
        "N": "my-fn",
        "Raw": 5,
    }
    assert v.passed and replayable_reason(doc) is None


def test_typed_substitution_only_for_int_whole_values():
    b = {"s": "str", "n": 42}
    assert substitute(
        {"a": "{{n}}", "b": "{{s}}", "c": "x{{n}}", "d": "{{$urlencode:n}}"}, b, typed=True
    ) == {"a": 42, "b": "str", "c": "x42", "d": "42"}
    assert substitute({"{{n}}": "{{n}}"}, b, typed=True) == {"42": 42}  # keys stay strings
    assert substitute("{{n}}", b) == "42"  # untyped (paths, headers) stays a string


class _Response_only_if:
    def __init__(self, status, body):
        self.status, self.body, self.headers = status, body, {}
        self.transport_error = None


class _Caller_only_if:
    def __init__(self, answers):
        self.answers, self.fired = answers, []

    def reset(self):
        return None

    def fire(self, service, step, body):
        self.fired.append(step["operation"])
        return self.answers[step["operation"]]


def _step_only_if(index, phase, operation, status, **extra):
    action = {"Action": operation, "Version": "2010-05-08"}
    return {
        "index": index,
        "phase": phase,
        "service": "iam",
        "operation": operation,
        "region": "{{region}}",
        "input": {"method": "POST", "path": "/", "headers": {}, "body": action},
        "output": {"status": status, "body": {}},
        "match": {"mode": "status-only"},
        **extra,
    }


def _doc_only_if(phase="teardown", names=("prior_issuer",)):
    """Read whether federation was on, disable it in the task, enable it again in teardown."""
    teardown = _step_only_if(
        3, phase, "EnableOutboundWebIdentityFederation", 200, only_if_minted=list(names)
    )
    return {
        "schema": "sim2real-fixture/v3",
        "id": "iam-federation-toggle",
        "scenario": "s",
        "task": "t",
        "metadata": {"source": "test", "service": "iam"},
        "bindings": [
            {"name": "account", "kind": "env"},
            {"name": "region", "kind": "env"},
            {
                "name": "prior_issuer",
                "kind": "minted",
                "origin": {"phase": "setup", "step": 1, "path": "$.IssuerIdentifier"},
            },
        ],
        "phases": [
            {"name": "setup", "kind": "script"},
            {"name": "task", "kind": "script"},
            {"name": "teardown", "kind": "script"},
        ],
        "steps": [
            _step_only_if(1, "setup", "GetOutboundWebIdentityFederationInfo", 200, optional=True),
            _step_only_if(2, "task", "DisableOutboundWebIdentityFederation", 200),
            teardown,
        ],
    }


def _caller(enabled):
    read = (
        _Response_only_if(200, {"IssuerIdentifier": "https://x"})
        if enabled
        else _Response_only_if(404, {})
    )
    return _Caller_only_if(
        {
            "GetOutboundWebIdentityFederationInfo": read,
            "DisableOutboundWebIdentityFederation": _Response_only_if(200, {}),
            "EnableOutboundWebIdentityFederation": _Response_only_if(200, {}),
        }
    )


def _replay_only_if(doc, caller):
    return replay_fixture(doc, caller, "123456789012", "us-west-2")


def test_only_if_minted_restores_a_setting_the_setup_read_found():
    caller = _caller(enabled=True)
    verdicts = _replay_only_if(_doc_only_if(), caller)
    assert caller.fired[-1] == "EnableOutboundWebIdentityFederation"
    assert verdicts[-1].passed and not verdicts[-1].skipped


def test_only_if_minted_skips_when_the_setup_read_found_nothing():
    caller = _caller(enabled=False)
    verdicts = _replay_only_if(_doc_only_if(), caller)
    assert "EnableOutboundWebIdentityFederation" not in caller.fired
    assert verdicts[-1].skipped and "prior_issuer" in verdicts[-1].not_needed_reason
    assert score_verdicts(verdicts)["blocked"] == 0


def test_an_absent_optional_binding_counts_as_unbound():
    doc = _doc_only_if()
    doc["bindings"][-1]["optional"] = True
    doc["steps"][0].pop("optional")
    caller = _caller(enabled=True)
    caller.answers["GetOutboundWebIdentityFederationInfo"] = _Response_only_if(200, {})
    verdicts = _replay_only_if(doc, caller)
    assert "EnableOutboundWebIdentityFederation" not in caller.fired
    assert verdicts[-1].skipped


@pytest.mark.parametrize("phase", ["setup", "task"])
def test_the_field_outside_teardown_is_a_fixture_defect(phase):
    doc = _doc_only_if(phase=phase)
    assert "only_if_minted" in (replayable_reason(doc) or "")
    (outcome,) = replay_documents([("f", doc)], _caller(True), "123456789012", "us-west-2")
    assert outcome.unreplayable


@pytest.mark.parametrize("names", [(), ("account",), ("nope",)])
def test_the_field_must_name_minted_bindings(names):
    assert "only_if_minted" in (replayable_reason(_doc_only_if(names=names)) or "")


def test_a_fixture_without_the_field_is_unaffected():
    doc = _doc_only_if()
    doc["steps"][-1].pop("only_if_minted")
    assert replayable_reason(doc) is None
    caller = _caller(enabled=False)
    _replay_only_if(doc, caller)
    assert caller.fired[-1] == "EnableOutboundWebIdentityFederation"


class _Response_teardown:
    def __init__(self, status, body):
        self.status, self.body, self.headers, self.transport_error = status, body, {}, None


class _Caller_teardown:
    def __init__(self, answers):
        self.answers, self.fired = answers, []

    def reset(self):
        return None

    def fire(self, service, step, body):
        self.fired.append(step["operation"])
        return self.answers[step["operation"]]


def _doc_teardown(optional=True, teardown_phase="teardown"):
    step = {"method": "POST", "headers": {}}
    return {
        "schema": "sim2real-fixture/v3",
        "id": "slr",
        "bindings": [
            {"name": "account", "kind": "env"},
            {"name": "region", "kind": "env"},
            {
                "name": "role",
                "kind": "minted",
                "origin": {"phase": "setup", "step": 1, "path": "$.RoleName"},
            },
        ],
        "phases": [{"name": "setup"}, {"name": "task"}, {"name": "teardown"}],
        "steps": [
            {
                "index": 1,
                "phase": "setup",
                "service": "iam",
                "operation": "CreateServiceLinkedRole",
                "optional": optional,
                "input": {**step, "path": "/", "body": {}},
                "output": {"status": 200, "body": {}},
                "match": {"mode": "status-only"},
            },
            {
                "index": 2,
                "phase": teardown_phase,
                "service": "iam",
                "operation": "DeleteServiceLinkedRole",
                "input": {**step, "path": "/", "body": {"RoleName": "{{role}}"}},
                "output": {"status": 200, "body": {}},
                "match": {"mode": "status-only"},
            },
        ],
    }


def _replay_teardown(doc, create_status=400, create_body=None):
    caller = _Caller_teardown(
        {
            "CreateServiceLinkedRole": _Response_teardown(create_status, create_body or {}),
            "DeleteServiceLinkedRole": _Response_teardown(200, {}),
        }
    )
    return replay_fixture(doc, caller, "123456789012", "us-west-2"), caller


def test_the_teardown_of_an_uncreated_resource_passes_unsent():
    verdicts, caller = _replay_teardown(_doc_teardown())
    teardown = verdicts[-1]
    assert teardown.passed and not teardown.blocked
    assert "nothing to tear down" in teardown.to_dict()["not_needed_reason"]
    assert teardown.skipped and teardown.to_dict()["skipped"] is True
    assert caller.fired == ["CreateServiceLinkedRole"]


def test_a_created_resource_is_still_torn_down():
    verdicts, caller = _replay_teardown(
        _doc_teardown(), create_status=200, create_body={"RoleName": "r"}
    )
    assert caller.fired == ["CreateServiceLinkedRole", "DeleteServiceLinkedRole"]
    assert verdicts[-1].passed and verdicts[-1].not_needed_reason is None


def test_a_binding_a_required_step_failed_to_mint_still_blocks():
    verdicts, _ = _replay_teardown(_doc_teardown(optional=False))
    assert verdicts[-1].blocked


def test_a_task_step_needing_an_unminted_optional_binding_still_blocks():
    verdicts, _ = _replay_teardown(_doc_teardown(teardown_phase="task"))
    assert verdicts[-1].blocked


def test_a_teardown_needing_an_unminted_endpoint_passes_unsent():
    doc = _doc_teardown()
    teardown = doc["steps"][1]
    teardown["input"]["body"] = {}
    teardown["endpoint"] = "https://{{role}}"
    verdicts, caller = _replay_teardown(doc)
    assert verdicts[-1].passed and not verdicts[-1].blocked
    assert caller.fired == ["CreateServiceLinkedRole"]


def test_a_successful_optional_step_that_minted_nothing_still_blocks_the_teardown():
    """It may have created the resource; passing the teardown unsent would leak it."""
    verdicts, caller = _replay_teardown(
        _doc_teardown(), create_status=200, create_body={"Unexpected": "shape"}
    )
    assert verdicts[-1].blocked
    assert caller.fired == ["CreateServiceLinkedRole"]


def test_an_unbound_key_keeps_the_teardown_blocked():
    """``substitute`` resolves keys too, so an unbound key is as missing as an unbound value."""
    doc = _doc_teardown()
    doc["steps"][1]["input"]["headers"] = {"x-{{other}}": "1"}
    verdicts, _ = _replay_teardown(doc)
    assert verdicts[-1].blocked


class _EchoCaller:
    def __init__(self):
        self.fired: list[tuple[str, object]] = []

    def reset(self, path):
        return None

    def fire(self, service, step, body):
        self.fired.append((step["input"]["path"], copy.deepcopy(body)))
        return StepResponse(200, body, {}, None)


def _doc_pinned(bindings, body, golden=None):
    return {
        "schema": "sim2real-fixture/v3",
        "id": "fx",
        "bindings": [{"name": "account", "kind": "env"}, {"name": "region", "kind": "env"}]
        + bindings,
        "phases": [{"name": "task", "kind": "script"}],
        "steps": [
            {
                "index": 1,
                "phase": "task",
                "service": "emr",
                "operation": "RunJobFlow",
                "region": "{{region}}",
                "input": {"method": "POST", "path": "/", "headers": {}, "body": body},
                "output": {"status": 200, "body": body if golden is None else golden},
                "match": {"mode": "golden"},
            }
        ],
    }


_RUN = {"name": "run", "kind": "generated", "generator": "name", "prefix": "sim2real-"}


def _replay_pinned(doc):
    caller = _EchoCaller()
    verdicts = replay_fixture(doc, caller, "123456789012", "us-west-2")
    return verdicts, caller.fired


def test_a_pinned_value_embedding_a_generated_token_resolves_it():
    cluster = {"name": "cluster", "kind": "input", "pinned": "{{run}}-cluster"}
    verdicts, fired = _replay_pinned(_doc_pinned([_RUN, cluster], {"Name": "{{cluster}}"}))
    assert re.fullmatch(r"sim2real-[0-9a-f]{8}-cluster", fired[0][1]["Name"])
    assert verdicts[0].passed


def test_a_pinned_value_that_is_exactly_an_epoch_token_stays_a_number():
    start = {"name": "start", "kind": "generated", "generator": "epoch", "offset_seconds": 0}
    since = {"name": "since", "kind": "input", "pinned": "{{start}}"}
    verdicts, fired = _replay_pinned(_doc_pinned([start, since], {"Since": "{{since}}"}))
    assert isinstance(fired[0][1]["Since"], int)
    assert verdicts[0].passed


def test_a_pinned_value_resolves_env_bindings():
    role = {"name": "role", "kind": "input", "pinned": "arn:aws:iam::{{account}}:role/r-{{region}}"}
    _, fired = _replay_pinned(_doc_pinned([role], {"Role": "{{role}}"}))
    assert fired[0][1]["Role"] == "arn:aws:iam::123456789012:role/r-us-west-2"


def test_a_chain_of_pinned_values_resolves_whatever_its_declaration_order():
    outer = {"name": "outer", "kind": "input", "pinned": "{{inner}}/x"}
    inner = {"name": "inner", "kind": "input", "pinned": "{{run}}-y"}
    _, fired = _replay_pinned(_doc_pinned([outer, inner, _RUN], {"P": "{{outer}}"}))
    assert re.fullmatch(r"sim2real-[0-9a-f]{8}-y/x", fired[0][1]["P"])


def test_a_pinned_generated_uuid_is_drawn_once_per_replay():
    name = {"name": "portal", "kind": "input", "pinned": "p-{{$generated_uuid}}"}
    body = {"A": "{{portal}}", "B": "{{portal}}"}
    verdicts, fired = _replay_pinned(_doc_pinned([name], body))
    sent = fired[0][1]
    assert sent["A"] == sent["B"] and "{{" not in sent["A"]
    assert verdicts[0].passed


def test_a_pinned_value_naming_itself_is_literal_text():
    """An SES template variable ``{{name}}`` is written as an input pinned to its own token."""
    var = {"name": "name", "kind": "input", "pinned": "Hello {{name}}"}
    _, fired = _replay_pinned(_doc_pinned([var], {"Html": "{{name}}"}))
    assert fired[0][1]["Html"] == "Hello {{name}}"
    assert replayable_reason(_doc_pinned([var], {})) is None


def test_a_name_no_binding_declares_stays_as_written():
    later = {"name": "later", "kind": "input", "pinned": "{{minted_later}}-x"}
    _, fired = _replay_pinned(_doc_pinned([later], {"P": "{{later}}"}))
    assert fired[0][1]["P"] == "{{minted_later}}-x"


def test_a_cycle_through_other_bindings_is_a_fixture_defect():
    a = {"name": "a", "kind": "input", "pinned": "{{b}}-a"}
    b = {"name": "b", "kind": "input", "pinned": "{{a}}-b"}
    doc = _doc_pinned([a, b], {"P": "{{a}}"})
    assert "cycle" in (replayable_reason(doc) or "")
    (outcome,) = replay_documents([("fx", doc)], _EchoCaller(), "123456789012", "us-west-2")
    assert outcome.unreplayable


def test_a_plain_pinned_value_is_unchanged():
    plain = {"name": "plain", "kind": "input", "pinned": "literal-value"}
    _, fired = _replay_pinned(_doc_pinned([plain], {"P": "{{plain}}"}))
    assert fired[0][1]["P"] == "literal-value"


def test_a_nameless_input_binding_does_not_crash_the_replayability_check():
    replayable_reason(_doc_pinned([{"kind": "input", "pinned": "x"}], {"A": "x"}))


class _Caller_regional:
    """Answers every step with ``body`` and records the request bodies it was handed."""

    def __init__(self, body):
        self._body = body
        self.sent = []

    def reset(self, path):
        return None

    def fire(self, service, step, body):
        self.sent.append(body)
        return StepResponse(200, self._body, {}, None)


def _doc_regional(request_body, golden_body, overrides=()):
    return {
        "schema": "sim2real-fixture/v3",
        "id": "f",
        "bindings": [{"name": "account", "kind": "env"}, {"name": "region", "kind": "env"}],
        "phases": [{"name": "task", "kind": "script"}],
        "steps": [
            {
                "index": 1,
                "phase": "task",
                "service": "states",
                "operation": "ListTagsForResource",
                "region": "us-west-2",
                "input": {"method": "POST", "path": "/", "headers": {}, "body": request_body},
                "output": {"status": 200, "body": golden_body},
                "match": {"mode": "golden", "overrides": list(overrides)},
            }
        ],
    }


@pytest.mark.parametrize("region", ["us-east-1", "us-west-2", "eu-west-1"])
def test_foreign_region_is_never_the_target_region(region):
    assert foreign_region(region) != region


def test_a_foreign_region_arn_stays_foreign_in_every_target_region():
    arn = "arn:aws:states:{{foreign_region}}:{{account}}:stateMachine:ghost"
    doc = _doc_regional(
        {"resourceArn": arn},
        {"message": f"Expected the ARN {arn} to be within region ({{{{region}}}})."},
    )
    for region in ("us-east-1", "us-west-2"):
        other = foreign_region(region)
        foreign_arn = f"arn:aws:states:{other}:1:stateMachine:ghost"
        answer = {"message": f"Expected the ARN {foreign_arn} to be within region ({region})."}
        caller = _Caller_regional(answer)
        verdict = replay_fixture(doc, caller, account="1", region=region)[0]
        assert caller.sent[0]["resourceArn"] == f"arn:aws:states:{other}:1:stateMachine:ghost"
        assert verdict.passed, verdict.diffs


def test_a_regex_policy_resolves_the_target_region():
    policy = {
        "path": "$.stateMachineArn",
        "policy": "shape:regex:^arn:aws:states:{{region}}:\\d{12}:stateMachine:.+$",
    }
    doc = _doc_regional({}, {"stateMachineArn": "x"}, [policy])
    answer = {"stateMachineArn": "arn:aws:states:us-east-1:123456789012:stateMachine:m"}
    assert replay_fixture(doc, _Caller_regional(answer), account="1", region="us-east-1")[0].passed
    wrong = {"stateMachineArn": "arn:aws:states:us-west-2:123456789012:stateMachine:m"}
    assert not replay_fixture(doc, _Caller_regional(wrong), account="1", region="us-east-1")[
        0
    ].passed


def test_a_regex_policy_takes_a_binding_as_literal_text():
    """A bound value's regex metacharacters (``.`` here) match only themselves."""
    policy = {"path": "$.Name", "policy": "shape:regex:^{{name}}$"}
    doc = _doc_regional({}, {"Name": "x"}, [policy])
    doc["bindings"].append({"name": "name", "kind": "input", "pinned": "a.b"})
    assert replay_fixture(doc, _Caller_regional({"Name": "a.b"}), account="1", region="us-east-1")[
        0
    ].passed
    assert not replay_fixture(
        doc, _Caller_regional({"Name": "aXb"}), account="1", region="us-east-1"
    )[0].passed


class _StubCaller_grade:
    """Returns one canned response, so the only variable is how the step is graded."""

    def __init__(self, status=200, body=None, headers=None):
        self._r = StepResponse(status, body if body is not None else {}, headers or {}, None)
        self.fired = 0

    def fire(self, service, step, body):
        self.fired += 1
        return self._r


def _step_grade(phase: str, golden_body, *, mode="golden", grade_body=None, index=1):
    s = {
        "index": index,
        "phase": phase,
        "service": "dynamodb",
        "operation": "CreateTable",
        "input": {"method": "POST", "path": "/", "headers": {}, "body": {}},
        "output": {"status": 200, "body": golden_body},
        "match": {"mode": mode},
    }
    if grade_body is not None:
        s["grade_body"] = grade_body
    return s


def _run_grade(step, phase, actual_body):
    return _run_step(step, phase, _StubCaller_grade(200, actual_body), {}, {})


def test_a_setup_body_is_not_graded_even_though_mode_says_golden():
    """A setup body is not graded although every recorded step declares ``mode: golden``."""
    step = _step_grade("setup", {"TableDescription": {"TableStatus": "ACTIVE"}})
    v = _run_grade(step, "setup", {"TableDescription": {"TableStatus": "CREATING"}})
    assert v.passed is True, "a setup body must not be graded by default"
    assert v.diffs == []
    assert v.golden_discarded is True, "and the drop must be visible"


def test_a_task_body_is_graded():
    step = _step_grade("task", {"TableDescription": {"TableStatus": "ACTIVE"}})
    v = _run_grade(step, "task", {"TableDescription": {"TableStatus": "CREATING"}})
    assert v.passed is False
    assert v.diffs, "a task step grades its golden"
    assert v.golden_discarded is False


def test_grade_body_true_grades_a_setup_body():
    step = _step_grade("setup", {"TableDescription": {"TableStatus": "ACTIVE"}}, grade_body=True)
    v = _run_grade(step, "setup", {"TableDescription": {"TableStatus": "CREATING"}})
    assert v.passed is False, "grade_body must actually grade"
    assert v.diffs == [("$.TableDescription.TableStatus", "value_mismatch")]
    assert v.golden_discarded is False, "nothing was discarded — it was graded"


def test_grade_body_true_passes_when_the_body_matches():
    body = {"TableDescription": {"TableStatus": "ACTIVE"}}
    v = _run_grade(_step_grade("teardown", body, grade_body=True), "teardown", body)
    assert v.passed is True and v.diffs == [] and v.golden_discarded is False


@pytest.mark.parametrize("value", [False, None, "true", 1, 0])
def test_only_the_literal_true_opts_in(value):
    """Only ``grade_body: true`` opts in; ``1`` and ``false`` do not."""
    step = _step_grade("setup", {"A": 1}, grade_body=value)
    v = _run_grade(step, "setup", {"A": 2})
    assert v.passed is True, f"grade_body={value!r} must not grade"
    assert v.golden_discarded is True


def test_an_explicit_status_only_mode_still_wins_under_grade_body():
    """`grade_body` lifts the phase restriction; it does not override the author's declared mode."""
    step = _step_grade("setup", {"A": 1}, mode="status-only", grade_body=True)
    v = _run_grade(step, "setup", {"A": 2})
    assert v.passed is True and v.diffs == []
    assert v.golden_discarded is True


def test_a_task_step_declaring_status_only_also_counts_its_discard():
    """A task step declaring ``status-only`` counts its golden as discarded."""
    v = _run_grade(_step_grade("task", {"A": 1}, mode="status-only"), "task", {"A": 2})
    assert v.passed is True and v.diffs == []
    assert v.golden_discarded is True


@pytest.mark.parametrize("golden", [{}, [], None, ""])
def test_a_step_with_no_real_body_is_not_a_discarded_golden(golden):
    """Only a non-empty authored body counts as a discarded golden."""
    v = _run_grade(_step_grade("setup", golden), "setup", {})
    assert v.golden_discarded is False


def test_the_discard_reaches_the_verdict_dict_and_the_score():
    v = _run_grade(_step_grade("teardown", {"Deleted": [{"Key": "k"}]}), "teardown", {})
    assert v.golden_discarded is True
    assert v.to_dict()["golden_discarded"] is True
    task = _run_grade(_step_grade("task", {"A": 1}, index=2), "task", {"A": 1})
    assert "golden_discarded" not in task.to_dict()
    out = score_verdicts([v, task])
    assert out["passed"] == 2 and out["failed"] == 0
    assert out["goldens_discarded"] == 1, (
        "a step counted `passed` may have been graded on a status byte"
    )


def test_the_count_is_beside_the_score_not_inside_it():
    """Discarded goldens are counted beside the score and do not change it."""
    clean = StepVerdict(1, "task", "s", "o")
    clean.passed = True
    dropped = StepVerdict(2, "setup", "s", "o")
    dropped.passed = True
    dropped.golden_discarded = True
    assert score_verdicts([clean, dropped])["score_pct"] == 100.0


class _Response_unminted:
    def __init__(self, status, body, transport_error=None):
        self.status, self.body, self.headers = status, body, {}
        self.transport_error = transport_error


class _Caller_unminted:
    def __init__(self, answers):
        self.answers, self.fired = answers, []

    def reset(self):
        return None

    def fire(self, service, step, body):
        self.fired.append(step["operation"])
        return self.answers[step["operation"]]


def _doc_unminted(skip=True, phase="teardown"):
    """A graded refusal that would mint a broker id, then a defensive DeleteBroker."""
    headers = {"Content-Type": "application/json"}
    return {
        "schema": "sim2real-fixture/v3",
        "id": "mq-refusal",
        "scenario": "s",
        "task": "t",
        "metadata": {"source": "test", "service": "mq"},
        "bindings": [
            {"name": "account", "kind": "env"},
            {"name": "region", "kind": "env"},
            {
                "name": "broker_id",
                "kind": "minted",
                "origin": {"phase": "task", "step": 1, "path": "$.brokerId"},
            },
        ],
        "phases": [{"name": "task", "kind": "script"}, {"name": "teardown", "kind": "script"}],
        "steps": [
            {
                "index": 1,
                "phase": "task",
                "service": "mq",
                "operation": "CreateBroker",
                "region": "{{region}}",
                "expect_status": 400,
                "input": {"method": "POST", "path": "/v1/brokers", "headers": headers, "body": {}},
                "output": {"status": 400, "body": {"errorAttribute": "engineType"}},
                "match": {"mode": "golden"},
            },
            {
                "index": 2,
                "phase": phase,
                "service": "mq",
                "operation": "DeleteBroker",
                "region": "{{region}}",
                **({"skip_if_unminted": True} if skip else {}),
                "input": {
                    "method": "DELETE",
                    "path": "/v1/brokers/{{broker_id}}",
                    "headers": headers,
                    "body": {},
                },
                "output": {"status": 200, "body": {}},
                "match": {"mode": "status-only"},
            },
        ],
    }


def _caller_unminted(create_status=400, create_body=None):
    return _Caller_unminted(
        {
            "CreateBroker": _Response_unminted(
                create_status, create_body or {"errorAttribute": "engineType"}
            ),
            "DeleteBroker": _Response_unminted(200, {}),
        }
    )


def _replay_unminted(doc, caller):
    return replay_fixture(doc, caller, "123456789012", "us-west-2")


def test_a_teardown_whose_binding_a_graded_refusal_never_minted_is_skipped():
    caller = _caller_unminted()
    verdicts = _replay_unminted(_doc_unminted(), caller)
    teardown = verdicts[-1]
    assert caller.fired == ["CreateBroker"]
    assert teardown.passed and not teardown.blocked and teardown.skipped
    d = teardown.to_dict()
    assert d["skipped"] is True and "broker_id" in d["not_needed_reason"]
    score = score_verdicts(verdicts)
    assert (score["failed"], score["blocked"], score["skipped"]) == (0, 0, 1)


def test_without_the_flag_the_same_teardown_still_blocks():
    verdicts = _replay_unminted(_doc_unminted(skip=False), _caller_unminted())
    assert verdicts[-1].blocked and not verdicts[-1].skipped
    assert score_verdicts(verdicts)["skipped"] == 0


def test_a_resource_the_target_did_create_is_still_torn_down():
    caller = _caller_unminted(create_status=200, create_body={"brokerId": "b-1"})
    verdicts = _replay_unminted(_doc_unminted(), caller)
    assert caller.fired == ["CreateBroker", "DeleteBroker"]
    assert verdicts[-1].passed and not verdicts[-1].skipped
    assert verdicts[-1].request_path == "/v1/brokers/b-1"


def test_a_create_that_answered_2xx_but_minted_nothing_still_blocks_the_teardown():
    """A 2xx may have created it under a drifted response shape; skipping would leak it."""
    caller = _caller_unminted(create_status=200, create_body={"BrokerArn": "arn:aws:mq:x"})
    verdicts = _replay_unminted(_doc_unminted(), caller)
    assert caller.fired == ["CreateBroker"]
    assert verdicts[-1].blocked and not verdicts[-1].skipped


def test_a_create_that_got_no_answer_skips_the_teardown():
    caller = _caller_unminted()
    caller.answers["CreateBroker"] = _Response_unminted(
        None, None, transport_error="connection refused"
    )
    verdicts = _replay_unminted(_doc_unminted(), caller)
    assert verdicts[-1].skipped and caller.fired == ["CreateBroker"]


def _polled_mint(doc):
    """The broker id is minted by a DescribeBroker polled until the broker runs."""
    doc["bindings"][-1]["origin"]["step"] = 2
    describe = {
        **copy.deepcopy(doc["steps"][0]),
        "index": 2,
        "operation": "DescribeBroker",
        "expect_status": 200,
        "input": {"method": "GET", "path": "/v1/brokers/b", "headers": {}, "body": {}},
        "output": {"status": 200, "body": {"brokerState": "RUNNING"}},
        "poll": {"path": "$.brokerState", "until": ["RUNNING"], "max_attempts": 2, "delay": 0},
    }
    doc["steps"].insert(1, describe)
    doc["steps"][-1]["index"] = 3
    return doc


def test_a_poll_that_ended_unmet_on_a_2xx_still_blocks_the_teardown():
    """The read found the broker, still starting: it exists, so it must be torn down."""
    caller = _caller_unminted()
    caller.answers["DescribeBroker"] = _Response_unminted(
        200, {"brokerState": "CREATION_IN_PROGRESS"}
    )
    verdicts = _replay_unminted(_polled_mint(_doc_unminted()), caller)
    assert verdicts[1].poll_unmet and verdicts[1].polls == 2
    assert verdicts[-1].blocked and not verdicts[-1].skipped


def test_a_poll_that_ended_on_an_error_skips_the_teardown():
    caller = _caller_unminted()
    caller.answers["DescribeBroker"] = _Response_unminted(404, {"message": "not found"})
    verdicts = _replay_unminted(_polled_mint(_doc_unminted()), caller)
    assert verdicts[1].poll_unmet
    assert verdicts[-1].skipped and "answered no 2xx" in verdicts[-1].not_needed_reason


def test_a_teardown_whose_create_was_never_sent_is_skipped():
    doc = _doc_unminted()
    doc["steps"][0]["input"]["path"] = "/v1/brokers/{{undeclared}}"
    caller = _caller_unminted()
    verdicts = _replay_unminted(doc, caller)
    assert verdicts[0].blocked and verdicts[-1].skipped
    assert caller.fired == []


def test_a_name_no_binding_declares_still_blocks():
    """The flag covers what was never minted, not a misspelt placeholder."""
    doc = _doc_unminted()
    doc["steps"][1]["input"]["path"] = "/v1/brokers/{{broker_id}}/{{brokr_id}}"
    verdicts = _replay_unminted(doc, _caller_unminted())
    assert verdicts[-1].blocked and not verdicts[-1].skipped


@pytest.mark.parametrize("phase", ["setup", "task"])
def test_the_flag_outside_teardown_is_a_fixture_defect(phase):
    doc = _doc_unminted(phase=phase)
    assert "skip_if_unminted" in (replayable_reason(doc) or "")
    (outcome,) = replay_documents([("f", doc)], _caller_unminted(), "123456789012", "us-west-2")
    assert outcome.unreplayable


class _Response_typed:
    def __init__(self, status, body):
        self.status, self.body, self.headers = status, body, {}
        self.transport_error = None


class _Caller_typed:
    def __init__(self, answers):
        self.answers, self.sent = answers, []

    def reset(self):
        return None

    def fire(self, service, step, body):
        self.sent.append((step["operation"], copy.deepcopy(body)))
        return self.answers[step["operation"]]


def _step_typed(index, phase, operation, body, status=200, **extra):
    return {
        "index": index,
        "phase": phase,
        "service": "acm",
        "operation": operation,
        "region": "{{region}}",
        "input": {"method": "POST", "path": "/", "headers": JSON_HEADERS, "body": body},
        "output": {"status": status, "body": {}},
        "match": {"mode": "status-only"},
        **extra,
    }


def _doc_typed(bindings, steps):
    return {
        "schema": "sim2real-fixture/v3",
        "id": "acm-restore",
        "scenario": "s",
        "task": "t",
        "metadata": {"source": "test", "service": "acm"},
        "bindings": [{"name": "region", "kind": "env"}, *bindings],
        "phases": [
            {"name": "setup", "kind": "script"},
            {"name": "task", "kind": "script"},
            {"name": "teardown", "kind": "script"},
        ],
        "steps": steps,
    }


def _minted(name, path, **flags):
    return {
        "name": name,
        "kind": "minted",
        "origin": {"phase": "setup", "step": 1, "path": path},
        **flags,
    }


def _replay_typed(doc, caller):
    return replay_fixture(doc, caller, "123456789012", "us-west-2")


def _expiry_doc(**flags):
    """Read DaysBeforeExpiry, change it, then write the read value back."""
    return _doc_typed(
        [_minted("orig_days", "$.ExpiryEvents.DaysBeforeExpiry", **flags)],
        [
            _step_typed(1, "setup", "GetAccountConfiguration", {}),
            _step_typed(
                2, "task", "PutAccountConfiguration", {"ExpiryEvents": {"DaysBeforeExpiry": 9}}
            ),
            _step_typed(
                3,
                "teardown",
                "PutAccountConfiguration",
                {"ExpiryEvents": {"DaysBeforeExpiry": "{{orig_days}}"}},
            ),
        ],
    )


def _expiry_caller():
    return _Caller_typed(
        {
            "GetAccountConfiguration": _Response_typed(
                200, {"ExpiryEvents": {"DaysBeforeExpiry": 45}}
            ),
            "PutAccountConfiguration": _Response_typed(200, {}),
        }
    )


def test_a_json_typed_binding_writes_back_the_number_aws_returned():
    caller = _expiry_caller()
    verdicts = _replay_typed(_expiry_doc(type="json"), caller)
    assert all(v.passed for v in verdicts)
    assert caller.sent[-1] == (
        "PutAccountConfiguration",
        {"ExpiryEvents": {"DaysBeforeExpiry": 45}},
    )


@pytest.mark.parametrize("flags", [{}, {"type": "string"}])
def test_a_default_binding_still_writes_back_text(flags):
    caller = _expiry_caller()
    _replay_typed(_expiry_doc(**flags), caller)
    assert caller.sent[-1][1] == {"ExpiryEvents": {"DaysBeforeExpiry": "45"}}


@pytest.mark.parametrize(
    "value", [[{"scanFrequency": "SCAN_ON_PUSH", "filter": "*"}], {"a": {"b": True}}, False, 1.5]
)
def test_a_json_typed_binding_carries_lists_objects_booleans_and_numbers(value):
    doc = _doc_typed(
        [_minted("orig", "$.rules", type="json")],
        [
            _step_typed(1, "setup", "GetRegistryScanningConfiguration", {}),
            _step_typed(2, "teardown", "PutRegistryScanningConfiguration", {"rules": "{{orig}}"}),
        ],
    )
    caller = _Caller_typed(
        {
            "GetRegistryScanningConfiguration": _Response_typed(200, {"rules": value}),
            "PutRegistryScanningConfiguration": _Response_typed(200, {}),
        }
    )
    _replay_typed(doc, caller)
    assert caller.sent[-1][1] == {"rules": value}


def _alias_doc(skip=True):
    """Read the account alias, set a new one, then restore the old alias if there was one."""
    return _doc_typed(
        [_minted("orig_alias", "$.AccountAliases[0]", optional=True)],
        [
            _step_typed(1, "setup", "ListAccountAliases", {}),
            _step_typed(2, "task", "CreateAccountAlias", {"AccountAlias": "new"}),
            _step_typed(
                3,
                "teardown",
                "CreateAccountAlias",
                {"AccountAlias": "{{orig_alias}}"},
                **({"skip_if_unminted": True} if skip else {}),
            ),
        ],
    )


def _alias_caller(aliases):
    return _Caller_typed(
        {
            "ListAccountAliases": _Response_typed(200, {"AccountAliases": aliases}),
            "CreateAccountAlias": _Response_typed(200, {}),
        }
    )


def test_an_absent_optional_binding_skips_a_skip_if_unminted_restore():
    caller = _alias_caller([])
    verdicts = _replay_typed(_alias_doc(), caller)
    restore = verdicts[-1]
    assert restore.skipped and restore.passed and not restore.blocked
    assert "absent from a 2xx answer" in restore.not_needed_reason
    assert [op for op, _ in caller.sent] == ["ListAccountAliases", "CreateAccountAlias"]
    assert score_verdicts(verdicts)["blocked"] == 0


def test_a_present_optional_binding_is_restored():
    caller = _alias_caller(["old"])
    verdicts = _replay_typed(_alias_doc(), caller)
    assert not verdicts[-1].skipped
    assert caller.sent[-1] == ("CreateAccountAlias", {"AccountAlias": "old"})


def test_an_absent_binding_that_is_not_optional_still_blocks_the_restore():
    doc = _alias_doc()
    del doc["bindings"][-1]["optional"]
    verdicts = _replay_typed(doc, _alias_caller([]))
    assert verdicts[-1].blocked and not verdicts[-1].skipped


def test_an_absent_optional_binding_is_dropped_from_a_restore_without_the_flag():
    """The password policy keeps the members that were set and leaves out the ones that were not."""
    doc = _doc_typed(
        [
            _minted("min_len", "$.PasswordPolicy.MinimumPasswordLength", type="json"),
            _minted("max_age", "$.PasswordPolicy.MaxPasswordAge", type="json", optional=True),
        ],
        [
            _step_typed(1, "setup", "GetAccountPasswordPolicy", {}),
            _step_typed(2, "task", "UpdateAccountPasswordPolicy", {"MinimumPasswordLength": 20}),
            _step_typed(
                3,
                "teardown",
                "UpdateAccountPasswordPolicy",
                {"MinimumPasswordLength": "{{min_len}}", "MaxPasswordAge": "{{max_age}}"},
            ),
        ],
    )
    caller = _Caller_typed(
        {
            "GetAccountPasswordPolicy": _Response_typed(
                200, {"PasswordPolicy": {"MinimumPasswordLength": 12}}
            ),
            "UpdateAccountPasswordPolicy": _Response_typed(200, {}),
        }
    )
    verdicts = _replay_typed(doc, caller)
    assert all(v.passed and not v.blocked for v in verdicts)
    assert caller.sent[-1] == ("UpdateAccountPasswordPolicy", {"MinimumPasswordLength": 12})


def test_an_optional_binding_minted_by_a_refusal_counts_as_unanswered():
    caller = _alias_caller([])
    caller.answers["ListAccountAliases"] = _Response_typed(403, {"message": "denied"})
    doc = _alias_doc()
    doc["steps"][0]["expect_status"] = 403
    verdicts = _replay_typed(doc, caller)
    assert "answered no 2xx" in verdicts[-1].not_needed_reason


@pytest.mark.parametrize(
    "mutate, needle",
    [
        (lambda d: d["bindings"][0].update(type="json"), "minted bindings only"),
        (lambda d: d["bindings"][0].update(optional=True), "minted bindings only"),
        (lambda d: d["bindings"][-1].update(type="number"), "type must be string or json"),
        (lambda d: d["bindings"][-1].update(optional="yes"), "optional must be a boolean"),
        (
            lambda d: d["steps"][1]["input"]["body"].update(AccountAlias="{{orig_alias}}"),
            "read in its input",
        ),
        (
            lambda d: d["steps"][2]["output"]["body"].update(AccountAlias="{{orig_alias}}"),
            "read in its output",
        ),
        (
            lambda d: d["steps"][2].update(
                match={
                    "mode": "golden",
                    "overrides": [{"path": "$.x", "policy": "shape:regex:^{{orig_alias}}$"}],
                }
            ),
            "read in its match",
        ),
        (
            lambda d: d["steps"].append(
                _step_typed(
                    4,
                    "teardown",
                    "ListAccountAliases",
                    {},
                    poll={
                        "path": "$.AccountAliases[0]",
                        "until": ["{{orig_alias}}"],
                        "delay": 1,
                        "max_attempts": 2,
                    },
                )
            ),
            "read in its poll",
        ),
    ],
)
def test_misdeclared_bindings_make_the_fixture_unreplayable(mutate, needle):
    doc = _alias_doc()
    mutate(doc)
    assert needle in (replayable_reason(doc) or "")
    (outcome,) = replay_documents([("f", doc)], _alias_caller([]), "123456789012", "us-west-2")
    assert outcome.unreplayable


def test_inline_interpolation_renders_json_values_as_text():
    bindings = {"rules": [{"b": 1, "a": True}], "flag": False, "n": 45, "s": "x"}
    assert substitute("r={{rules}};f={{flag}};n={{n}};s={{s}}", bindings) == (
        'r=[{"a":true,"b":1}];f=false;n=45;s=x'
    )
    assert substitute({"{{s}}": "{{flag}}"}, bindings, typed=True) == {"x": False}
    assert substitute("{{flag}}", bindings) == "false"


def test_whole_value_substitution_keeps_strings_and_epoch_ints_as_before():
    bindings = {"s": "45", "epoch": 1700000000}
    assert substitute("{{s}}", bindings, typed=True) == "45"
    assert substitute("{{epoch}}", bindings, typed=True) == 1700000000
    assert substitute("{{$urlencode:s}}", bindings, typed=True) == "45"


def test_helpers():
    assert [as_text(v) for v in ("a", True, 3, 2.5, {"b": [1]})] == [
        "a",
        "true",
        "3",
        "2.5",
        '{"b":[1]}',
    ]
    assert whole_placeholder("{{a}}") == "a"
    assert whole_placeholder("x{{a}}") is None
    assert whole_placeholder("{{$urlencode:a}}") is None
    body = {"keep": "{{a}}", "drop": "{{b}}", "inner": [{"drop": "{{b}}", "k": 1}], "t": "x{{b}}"}
    assert omit_members(body, {"b"}) == {"keep": "{{a}}", "inner": [{"k": 1}], "t": "x{{b}}"}


def test_a_form_body_sends_booleans_as_query_protocol_text():
    headers = {"Content-Type": "application/x-www-form-urlencoded"}
    encoded = encode_request_body({"Action": "Set", "Enabled": True, "Count": 3}, headers)
    assert encoded == b"Action=Set&Count=3&Enabled=true"


_URL = "http://internal.example/coral/com.example.service/"


def _answer_unroutable(status, body=None, headers=None, code=None):
    return SimpleNamespace(
        status=status, body=body if body is not None else {}, headers=headers or {}, error_code=code
    )


@pytest.mark.parametrize(
    ("answer", "codes"),
    [
        (_answer_unroutable(400, code="InvalidAction"), ["InvalidAction"]),
        (
            _answer_unroutable(404, headers={"X-Amzn-ErrorType": "UnknownService"}),
            ["UnknownService"],
        ),
        (
            _answer_unroutable(
                404, headers={"x-amzn-errortype": f"UnknownOperationException:{_URL}"}
            ),
            ["UnknownOperationException"],
        ),
        (
            _answer_unroutable(
                400, headers={"x-amzn-errortype": f"{_URL}#UnknownOperationException"}
            ),
            ["UnknownOperationException"],
        ),
        (_answer_unroutable(400, headers={"x-amzn-errortype": _URL}), []),
        (
            _answer_unroutable(
                400, {"__type": "com.example#UnknownOperationException", "message": "m"}
            ),
            ["UnknownOperationException"],
        ),
        (_answer_unroutable(400, {"__type": f"{_URL}#AmbiguousService"}), ["AmbiguousService"]),
        (
            _answer_unroutable(
                400, {"ErrorResponse": {"Error": {"Code": "InvalidAction", "Message": "m"}}}
            ),
            ["InvalidAction"],
        ),
        (
            _answer_unroutable(
                400, {"Response": {"Errors": {"Error": [{"Code": "InvalidAction"}]}}}
            ),
            ["InvalidAction"],
        ),
        (_answer_unroutable(404, {"UnknownOperationException": ""}), ["UnknownOperationException"]),
        (
            _answer_unroutable(400, {"__type": "UnknownService"}, code="UnknownService"),
            ["UnknownService"],
        ),
        (_answer_unroutable(404, {"unknownservice": {}, "message": "m"}), ["unknownservice"]),
        (_answer_unroutable(200, {"Table": {"TableName": "t"}}), []),
        (_answer_unroutable(400, {"TableName": "t", "Error": "x"}), []),
        (_answer_unroutable(400, "plain text"), []),
    ],
)
def test_error_codes_reads_each_form_bare(answer, codes):
    assert error_codes(answer) == codes


def test_error_codes_reads_the_xml_code_only_when_botocore_read_none():
    body = {"ErrorResponse": {"Error": {"Code": "InvalidAction"}}}
    assert error_codes(_answer_unroutable(400, body, code="ValidationError")) == ["ValidationError"]


@pytest.mark.parametrize(
    ("answer", "why"),
    [
        (_answer_unroutable(501), "501"),
        (_answer_unroutable(501, code="NotImplemented"), "501 NotImplemented"),
        (_answer_unroutable(400, code="InvalidAction"), "400 InvalidAction"),
        (
            _answer_unroutable(404, {"__type": "unknownoperationexception"}),
            "404 unknownoperationexception",
        ),
        (
            _answer_unroutable(403, headers={"x-amzn-errortype": "UNKNOWNSERVICE"}),
            "403 UNKNOWNSERVICE",
        ),
        (
            _answer_unroutable(500, {"__type": "AmbiguousService"}, code="500"),
            "500 AmbiguousService",
        ),
        (
            _answer_unroutable(404, {"UnknownOperationException": ""}),
            "404 UnknownOperationException",
        ),
    ],
)
def test_a_501_or_a_listed_code_on_a_4xx_or_500_is_unroutable(answer, why):
    assert unroutable(answer) == why


@pytest.mark.parametrize("status", [200, 202, 429, 502, 503, 504, None])
@pytest.mark.parametrize("code", replay.UNROUTABLE_ERROR_CODES)
def test_a_listed_code_on_a_2xx_429_or_gateway_status_is_not_unroutable(status, code):
    assert unroutable(_answer_unroutable(status, {"__type": code}, code=code)) is None


@pytest.mark.parametrize(
    "code",
    [
        "AccessDenied",
        "AccessDeniedException",
        "UnrecognizedClientException",
        "UnrecognizedClient",
        "InvalidClientTokenId",
        "SignatureDoesNotMatch",
        "ThrottlingException",
        "ResourceNotFoundException",
        "InternalFailure",
    ],
)
@pytest.mark.parametrize("status", [400, 403, 404, 500])
def test_an_auth_or_other_error_code_is_not_unroutable(code, status):
    answer = _answer_unroutable(status, {"__type": code}, {"x-amzn-errortype": code}, code=code)
    assert unroutable(answer) is None


class _Caller_unroutable:
    def __init__(self, *answers):
        self.answers, self.sent = list(answers), 0

    def fire(self, service, step, body):
        self.sent += 1
        return self.answers[min(self.sent, len(self.answers)) - 1]


@pytest.fixture
def sleeps_unroutable(monkeypatch):
    taken: list[float] = []
    monkeypatch.setattr(replay.time, "sleep", taken.append)
    return taken


def _step_unroutable(retry_on):
    return {"service": "dynamodb", "retry_on_status": retry_on, "retry_max": 4, "retry_delay": 1.0}


@pytest.mark.parametrize("fast", [False, True])
def test_retry_on_status_ends_on_an_unroutable_answer(sleeps_unroutable, fast):
    caller = _Caller_unroutable(
        _answer_unroutable(404, {"__type": "UnknownOperationException"}), _answer_unroutable(200)
    )
    response = replay._fire(_step_unroutable([404]), caller, None, fast)
    assert caller.sent == 1 and sleeps_unroutable == [] and response.status == 404
    caller = _Caller_unroutable(
        _answer_unroutable(400, code="ThrottlingException"), _answer_unroutable(501)
    )
    response = replay._fire(_step_unroutable([400, 501]), caller, None, fast)
    assert caller.sent == 2 and response.status == 501


def test_retry_on_status_still_retries_a_routable_answer(sleeps_unroutable):
    caller = _Caller_unroutable(
        _answer_unroutable(404, {"__type": "ResourceNotFoundException"}), _answer_unroutable(200)
    )
    assert replay._fire(_step_unroutable([404]), caller, None, False).status == 200
    assert caller.sent == 2 and sleeps_unroutable == [1.0]
    caller = _Caller_unroutable(_answer_unroutable(503, {"__type": "UnknownService"}))
    replay._fire(_step_unroutable([503]), caller, None, False)
    assert caller.sent == 5


def test_a_step_without_retry_on_status_is_sent_once(sleeps_unroutable):
    caller = _Caller_unroutable(_answer_unroutable(500), _answer_unroutable(200))
    assert replay._fire({"service": "dynamodb"}, caller, None, False).status == 500
    assert caller.sent == 1 and sleeps_unroutable == []


@pytest.mark.parametrize("code", ["NotImplemented", "NotImplementedException", "UnknownOperation"])
def test_both_engines_read_the_same_unroutable_codes(code):
    from fidelity_tests_runner import verdicts

    assert unroutable(_answer_unroutable(400, {"__type": code}, code=code)) == f"400 {code}"
    assert code.lower() in verdicts.NOT_IMPLEMENTED_CODES
    assert verdicts.NOT_IMPLEMENTED_CODES == {c.lower() for c in replay.UNROUTABLE_ERROR_CODES}


class _StubResponse_described:
    def __init__(self, status=200, body=None, headers=None, transport_error=None):
        self.status = status
        self.body = body
        self.headers = headers or {}
        self.transport_error = transport_error


class _StubCaller_described:
    def __init__(self, response):
        self._response = response

    def fire(self, service, step, body):
        return self._response

    def reset(self):
        return None


def _step_described(**over):
    step = {
        "index": 1,
        "phase": "task",
        "service": "sqs",
        "operation": "ListQueues",
        "input": {"method": "POST", "path": "/", "headers": {}, "body": {}},
        "output": {"status": 200, "body": {"Count": 1}, "headers": {}},
    }
    step.update(over)
    return step


def _run_described(step, response, phase="task"):
    return _run_step(step, phase, _StubCaller_described(response), {}, {}, fast=True)


def test_unpinned_status_is_graded_against_the_recorded_one():
    v = _run_described(_step_described(), _StubResponse_described(200, {"Count": 1}))
    assert v.expected_status == 200
    assert v.status_expectation == "200"


def test_a_2xx_other_than_the_recorded_one_fails():
    """A recorded 204 is graded exactly: a 200 is a different answer, in every phase."""
    step = _step_described(output={"status": 204, "body": {}, "headers": {}})
    for phase in ("setup", "task", "teardown"):
        assert _run_described(step, _StubResponse_described(204, {}), phase=phase).passed, phase
        v = _run_described(step, _StubResponse_described(200, {}), phase=phase)
        assert not v.passed and not v.status_ok and v.status_expectation == "204", phase


def test_expect_status_wins_over_the_recorded_status():
    step = _step_described(expect_status=202, output={"status": 200, "body": {}, "headers": {}})
    assert _run_described(step, _StubResponse_described(202, {})).status_ok
    assert not _run_described(step, _StubResponse_described(200, {})).status_ok


def test_pinned_status_records_the_pinned_value():
    step = _step_described(
        expect_status=400, output={"status": 400, "body": {"Count": 1}, "headers": {}}
    )
    v = _run_described(step, _StubResponse_described(400, {"Count": 1}))
    assert v.expected_status == 400
    assert v.status_expectation == "400"
    assert v.status_ok is True


def test_a_zero_expect_status_is_not_treated_as_pinned():
    """``expect_status: 0`` reads as unpinned, not as a status nothing can satisfy."""
    v = _run_described(_step_described(expect_status=0), _StubResponse_described(200, {"Count": 1}))
    assert v.expected_status == 200
    assert v.status_expectation == "200"


def test_expected_headers_is_recorded_when_header_diffing_runs():
    step = _step_described(
        output={"status": 200, "body": {"Count": 1}, "headers": {"x-amzn-requestid": "r1"}}
    )
    v = _run_described(step, _StubResponse_described(200, {"Count": 1}, {"x-amzn-requestid": "r1"}))
    assert v.expected_headers == {"x-amzn-requestid": "r1"}


def test_expected_headers_stays_none_when_the_golden_has_no_headers():
    v = _run_described(_step_described(), _StubResponse_described(200, {"Count": 1}))
    assert v.expected_headers is None


def test_diff_details_carries_the_values_behind_a_body_diff():
    v = _run_described(_step_described(), _StubResponse_described(200, {"Count": 99}))
    assert not v.passed
    detail = next(d for d in v.diff_details if d["path"].endswith("Count"))
    assert detail["expected"] == 1
    assert detail["actual"] == 99
    assert detail["reason"]


def test_diff_details_is_empty_when_nothing_diverged():
    v = _run_described(_step_described(), _StubResponse_described(200, {"Count": 1}))
    assert v.passed
    assert v.diff_details == []


def test_a_diff_under_sort_keys_names_the_element_that_was_actually_compared():
    """Under ``sort_keys`` the verdict publishes the sorted bodies, so diff paths name compared
    values.
    """
    step = _step_described(
        output={
            "status": 200,
            "body": {"Items": [{"Id": "a", "V": 1}, {"Id": "b", "V": 2}]},
            "headers": {},
        },
        match={"sort_keys": [{"path": "$.Items", "key": "Id"}]},
    )
    # Same set, reverse order, and `b`'s value diverges. Sorted by Id both sides align, so the
    # single diff is at $.Items[1].V — which is `b` ONLY in the sorted view.
    v = _run_described(
        step, _StubResponse_described(200, {"Items": [{"Id": "b", "V": 99}, {"Id": "a", "V": 1}]})
    )
    assert not v.passed
    (detail,) = [d for d in v.diff_details if d["path"].startswith("$.Items")]
    assert detail["expected"] == 2
    assert detail["actual"] == 99  # unsorted, this resolved to `a`'s V == 1
    assert v.actual_body == {"Items": [{"Id": "a", "V": 1}, {"Id": "b", "V": 99}]}


def test_without_sort_keys_the_actual_body_is_the_response_verbatim():
    body = {"Items": [{"Id": "b"}, {"Id": "a"}]}
    v = _run_described(
        _step_described(output={"status": 200, "body": body, "headers": {}}),
        _StubResponse_described(200, body),
    )
    assert v.actual_body is body


def test_diff_details_resolves_header_paths_case_insensitively():
    """Header diff paths resolve case-insensitively against mixed-case goldens."""
    v = StepVerdict(1, "task", "sqs", "ListQueues")
    v.diffs = [("$headers.X-Amzn-RequestId", "mismatch")]
    v.expected_headers = {"X-Amzn-RequestId": "expected-id"}
    v.actual_headers = {"x-amzn-requestid": "actual-id"}
    details = _describe_diffs(v)
    assert details == [
        {
            "path": "$headers.X-Amzn-RequestId",
            "reason": "mismatch",
            "expected": "expected-id",
            "actual": "actual-id",
            "dimension": "header",
        }
    ]


def test_a_status_mismatch_with_no_body_diff_still_names_the_status():
    v = _run_described(_step_described(), _StubResponse_described(400, {"Count": 1}))
    assert (v.diffs, v.diverged) == ([], ["status"])
    assert v.to_dict()["diverged"] == ["status"]


def test_a_transport_error_names_no_status_dimension():
    v = _run_described(
        _step_described(), _StubResponse_described(None, None, transport_error="connection refused")
    )
    assert v.diverged == ["other"]


def test_each_diff_detail_names_its_dimension():
    step = _step_described(
        expect_status=400,
        output={
            "status": 400,
            "body": {"__type": "ResourceNotFoundException", "message": "no queue", "Q": "a"},
            "headers": {"x-amzn-query-error": "AWS.SimpleQueueService.NonExistentQueue"},
        },
    )
    actual = {"__type": "ValidationException", "message": "bad", "Q": "b"}
    v = _run_described(step, _StubResponse_described(400, actual, {"x-amzn-query-error": "Other"}))
    assert {d["path"]: d["dimension"] for d in v.diff_details} == {
        "$.__type": "code",
        "$.message": "message",
        "$.Q": "field",
        "$headers.x-amzn-query-error": "code",
    }
    assert v.diverged == ["code", "message", "field"]


def test_a_message_text_under_the_other_key_case_reads_its_actual_there():
    """The key case is invisible to the SDK; the detail shows both texts it compared."""
    step = _step_described(
        expect_status=400,
        output={"status": 400, "body": {"__type": "QueueDoesNotExist", "Message": "a"}},
    )
    v = _run_described(
        step, _StubResponse_described(400, {"__type": "QueueDoesNotExist", "message": "b"})
    )
    assert v.diff_details == [
        {
            "path": "$.Message",
            "reason": "value_mismatch",
            "expected": "a",
            "actual": "b",
            "dimension": "message",
        }
    ]
    assert _run_described(
        step, _StubResponse_described(400, {"__type": "QueueDoesNotExist", "message": "a"})
    ).passed


@pytest.mark.parametrize(
    "status,service,operation,code,key",
    [
        (200, "sqs", "GetQueueUrl", "QueueDoesNotExist", "Message"),  # a 2xx answer's member
        (400, "dynamodb", "GetItem", "ResourceNotFoundException", "message"),  # modeled message
        (400, "transfer", "DescribeServer", "InvalidRequestException", "Message"),  # modeled
        (400, "s3", "GetObject", "NoSuchKey", "Message"),  # not JSON
    ],
)
def test_the_message_key_case_is_graded_where_an_sdk_sees_it(status, service, operation, code, key):
    other = {"message": "Message", "Message": "message"}[key]
    golden = {"__type": code, key: "a"}
    step = _step_described(
        service=service, operation=operation, output={"status": status, "body": golden}
    )
    v = _run_described(step, _StubResponse_described(status, {"__type": code, other: "a"}))
    assert v.diffs == [(f"$.{key}", "missing")]
    assert v.diff_details[0]["actual"] is None


def test_diff_details_reports_none_for_a_missing_value_rather_than_raising():
    v = StepVerdict(1, "task", "sqs", "ListQueues")
    v.diffs = [("$.Absent", "missing"), ("$headers.absent", "missing")]
    v.expected_body = {}
    v.actual_body = {}
    details = _describe_diffs(v)
    assert [d["expected"] for d in details] == [None, None]
    assert [d["actual"] for d in details] == [None, None]
    # The `reason` token, not the value, is what distinguishes absent from null.
    assert all(d["reason"] == "missing" for d in details)


def test_a_non_task_step_is_status_only_even_when_it_declares_golden_mode():
    """A non-task step is graded status-only even when it declares ``mode: golden``."""
    step = _step_described(match={"mode": "golden"})
    for phase in ("setup", "teardown"):
        v = _run_described(step, _StubResponse_described(200, {"Count": 99}), phase=phase)
        assert v.passed is True, phase
        assert v.diffs == []
        assert v.expected_body is None


def test_a_task_step_still_takes_its_mode_from_the_step():
    """A task step honours an explicit ``status-only`` mode."""
    v = _run_described(
        _step_described(match={"mode": "status-only"}), _StubResponse_described(200, {"Count": 99})
    )
    assert v.passed is True
    assert v.diffs == []


def test_a_placeholder_golden_body_is_not_compared():
    """A streaming-body placeholder golden is not compared; the step grades on status."""
    step = _step_described(
        output={"status": 200, "body": STREAMING_BODY_PLACEHOLDER, "headers": {}}
    )
    v = _run_described(step, _StubResponse_described(200, {"Body": "real bytes"}))
    assert v.passed is True
    assert v.diffs == []
    assert v.expected_body is None


def test_to_dict_carries_the_self_description_to_a_json_consumer():
    """``to_dict`` carries the self-describing fields to JSON consumers."""
    v = _run_described(
        _step_described(output={"status": 200, "body": {"Count": 1}, "headers": {"x-req": "r1"}}),
        _StubResponse_described(200, {"Count": 99}, {"x-req": "r2"}),
    )
    d = v.to_dict()
    assert not v.passed
    assert (d["expected_status"], d["status_expectation"]) == (200, "200")
    assert d["expected_headers"] == {"x-req": "r1"}
    detail = next(x for x in d["diff_details"] if x["path"].endswith("Count"))
    assert (detail["expected"], detail["actual"]) == (1, 99)


def test_to_dict_describes_the_status_grading_even_on_a_passing_step():
    """Status grading is described on passing steps; only diff and body fields need a failure."""
    d = _run_described(
        _step_described(expect_status=200), _StubResponse_described(200, {"Count": 1})
    ).to_dict()
    assert d["passed"] is True
    assert d["status_expectation"] == "200"
    assert "diff_details" not in d


def test_defaults_are_set_before_any_step_runs():
    """A consumer reading a fresh verdict must not hit AttributeError."""
    v = StepVerdict(1, "task", "sqs", "ListQueues")
    assert v.expected_status == 0
    assert v.status_expectation == ""
    assert v.expected_headers is None
    assert v.diff_details == []


def test_diff_details_of_an_identity_pair_compare_the_paired_elements():
    """The counterpart sits at another index; the detail must show IT, not ``actual[i]``."""
    golden = {"Voices": [{"Id": "A", "Lang": "en"}, {"Id": "B", "Lang": "fr"}]}
    step = _step_described(
        output={"status": 200, "body": golden, "headers": {}},
        match={
            "mode": "golden",
            "overrides": [{"path": "$.Voices", "policy": "shape:array-unordered-exact"}],
        },
    )
    v = _run_described(
        step,
        _StubResponse_described(
            200, {"Voices": [{"Id": "B", "Lang": "de"}, {"Id": "A", "Lang": "en"}]}
        ),
    )
    assert v.diff_details == [
        {
            "path": '$.Voices[Id="B"].Lang',
            "reason": "value_mismatch",
            "expected": "fr",
            "actual": "de",
            "dimension": "field",
        }
    ]


def test_a_step_without_a_recorded_status_is_unreplayable():
    from fidelity_tests_runner.wire.replay import replayable_reason

    doc = {"schema": "sim2real-fixture/v3", "id": "x", "phases": [{"name": "task"}]}
    step = _step_described(output={"body": {}})
    assert "output.status" in replayable_reason({**doc, "steps": [step]})
    assert (
        replayable_reason({**doc, "steps": [_step_described(expect_status=200, output={})]}) is None
    )


class _EchoCaller_verified:
    """Records every fired body; echoes it back as the response."""

    def __init__(self):
        self.bodies: list[dict] = []
        self.endpoint = ""

    def reset(self, path):
        return None

    def fire(self, service, step, body):
        self.bodies.append(copy.deepcopy(body))
        return StepResponse(200, body, {}, None)


def _doc_verified():
    return {
        "schema": "sim2real-fixture/v3",
        "id": "ses-identity",
        "bindings": [
            {"name": "account", "kind": "env"},
            {"name": "region", "kind": "env"},
            {"name": "verified_domain", "kind": "env"},
        ],
        "phases": [{"name": "task"}],
        "steps": [
            {
                "index": 1,
                "phase": "task",
                "service": "sesv2",
                "operation": "GetEmailIdentity",
                "input": {"method": "GET", "path": "/v2/email/identities/{{verified_domain}}"},
                "output": {"status": 200, "body": {}},
                "match": {"mode": "golden"},
            },
            {
                "index": 2,
                "phase": "task",
                "service": "sesv2",
                "operation": "SendEmail",
                "input": {
                    "method": "POST",
                    "path": "/v2/email/outbound-emails",
                    "body": {"FromEmailAddress": "sender@{{verified_domain}}"},
                },
                "output": {"status": 200, "body": {}},
                "match": {"mode": "golden"},
            },
        ],
    }


def _sent_from(caller):
    return caller.bodies[-1]["FromEmailAddress"].split("@", 1)[1]


def test_without_one_a_fresh_non_reserved_name_is_used_per_replay():
    first, second = _EchoCaller_verified(), _EchoCaller_verified()
    replay_fixture(_doc_verified(), first, "111122223333", "us-west-2")
    replay_fixture(_doc_verified(), second, "111122223333", "us-west-2")
    a, b = _sent_from(first), _sent_from(second)
    assert a != b
    for name in (a, b):
        assert name.endswith("." + REPLAY_DOMAIN_PARENT)
        assert not name.endswith((".test", ".example", ".invalid", ".localhost"))
        assert "example." not in name


_TOKEN = {"name": "tok", "kind": "generated", "generator": "uuid"}


def test_uuid_generated_once_per_replay_and_its_echo_graded_exactly():
    doc = _doc_generated(
        [_TOKEN],
        [
            _step_generated(
                1, "/", {"ClientRequestToken": "{{tok}}"}, {"ClientRequestToken": "{{tok}}"}
            ),
            _step_generated(2, "/", {"Token": "{{tok}}"}, {"Token": "{{tok}}"}),
        ],
    )
    tokens = []
    for _ in range(2):
        caller = _RecordingCaller()
        verdicts = replay_fixture(doc, caller, "123456789012", "us-west-2")
        assert all(v.passed for v in verdicts), [v.diffs for v in verdicts]
        (_, b1), (_, b2) = caller.fired
        assert re.fullmatch(
            r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}",
            b1["ClientRequestToken"],
        )
        assert b2["Token"] == b1["ClientRequestToken"]
        tokens.append(b1["ClientRequestToken"])
    assert tokens[0] != tokens[1]


def test_uuid_echo_of_another_value_is_a_diff():
    doc = _doc_generated(
        [_TOKEN],
        [_step_generated(1, "/", {"ClientRequestToken": "{{tok}}"}, {"VersionId": "{{tok}}"})],
    )
    caller = _RecordingCaller(response_body={"VersionId": "00000000-0000-4000-8000-000000000000"})
    (v,) = replay_fixture(doc, caller, "123456789012", "us-west-2")
    assert not v.passed and any(p == "$.VersionId" for p, _ in v.diffs)


def test_uuid_binding_is_valid():
    assert replay_mod.generated_bindings_reason(_doc_generated([_TOKEN], [])) is None


def test_every_sent_step_reports_its_elapsed_time():
    caller = _RecordingCaller()
    verdicts = replay_fixture(_two_step_name_doc(), caller, "123456789012", "us-west-2")
    times = [v.to_dict()["elapsed_ms"] for v in verdicts]
    assert all(isinstance(t, int) and t >= 0 for t in times) and times == sorted(times)
