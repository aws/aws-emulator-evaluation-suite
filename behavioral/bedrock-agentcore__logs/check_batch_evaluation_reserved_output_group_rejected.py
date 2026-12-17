"""batch-evaluation-reserved-output-group-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluation-reserved-output-group-rejected"
GROUP = "evaluations"
SERVICES = ["bedrock-agentcore", "logs"]

_SETTLED = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED")
_RESERVED_MESSAGE = (
    "logGroupName must not be under the service-reserved namespace "
    "'/aws/bedrock-agentcore/evaluations/' (except the default group "
    "'/aws/bedrock-agentcore/evaluations/batch-evaluations/results/default')."
)


def _error(call):
    """(code, message) of the ClientError ``call`` raises; an unexpected success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call was accepted: {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An output log group under the reserved /aws/bedrock-agentcore/evaluations/ prefix is
    refused, no job or group appears, and the same request naming a caller's own group runs.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-start.html
    """
    agentcore = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")
    label = ctx.unique_name("sim2real-xsvc-brsv-")
    traces = f"/sim2real/{label}/spans-in"
    reserved = f"/aws/bedrock-agentcore/evaluations/{label}"
    allowed = f"/sim2real/{label}/scores"
    service = f"{label}.DEFAULT"

    logs.create_log_group(logGroupName=traces, tags={"sim2real": CHECK})
    ctx.on_cleanup(_missing_ok(lambda: logs.delete_log_group(logGroupName=traces)))
    ctx.on_cleanup(_missing_ok(lambda: logs.delete_log_group(logGroupName=allowed)))
    _seed(logs, traces, service)

    job_name = "rsvd_" + uuid.uuid4().hex[:20]

    def start(group):
        return agentcore.start_batch_evaluation(
            batchEvaluationName=job_name,
            evaluators=[{"evaluatorId": "Builtin.Helpfulness"}],
            dataSourceConfig={"cloudWatchLogs": {"serviceNames": [service],
                                                 "logGroupNames": [traces]}},
            outputConfig={"cloudWatchConfig": {"logGroupName": group}},
            tags={"sim2real": CHECK},
        )

    code, message = _error(lambda: start(reserved))
    assert code == "ValidationException", f"the reserved group was refused with {code!r}"
    assert message == _RESERVED_MESSAGE, f"the refusal read {message!r}"
    assert _jobs_named(agentcore, job_name) == [], "a refused request still created a job"
    assert _groups(logs, reserved) == [], f"the refused request created {reserved!r}"

    job = start(allowed)["batchEvaluationId"]
    ctx.on_cleanup(lambda: _drop_job(agentcore, job))
    listed = _until(lambda: _jobs_named(agentcore, job_name), bool, _within(ctx, 60.0),
                    f"the accepted job listed under {job_name}")
    assert listed == [job], (
        f"the accepted request is not the one job named {job_name!r}"
    )
    state = _until(lambda: agentcore.get_batch_evaluation(batchEvaluationId=job)["status"],
                   lambda s: s in _SETTLED, _within(ctx, 600.0), "the accepted job settled")
    assert state == "COMPLETED", f"the accepted job ended {state!r}"
    assert _groups(logs, allowed) == [allowed], f"the accepted job never created {allowed!r}"
    assert _groups(logs, reserved) == [], f"{reserved!r} appeared after the accepted job ran"


def _seed(logs, group, service):
    """One invoke_agent span under the OpenTelemetry GenAI convention."""
    logs.create_log_stream(logGroupName=group, logStreamName="spans")
    stop = time.time_ns()
    span = {
        "resource": {"attributes": {"service.name": service}},
        "scope": {"name": "opentelemetry.instrumentation.custom_agent"},
        "traceId": uuid.uuid4().hex,
        "spanId": uuid.uuid4().hex[8:24],
        "name": "invoke_agent unit_converter",
        "kind": "INTERNAL",
        "startTimeUnixNano": stop - 1_000_000_000,
        "endTimeUnixNano": stop,
        "durationNano": 1_000_000_000,
        "attributes": {
            "session.id": f"chat-{uuid.uuid4().hex}",
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "unit_converter",
            "gen_ai.task.input": "How many centimetres are in one metre?",
            "gen_ai.task.output": "One metre is one hundred centimetres.",
        },
        "status": {"code": "OK"},
    }
    logs.put_log_events(logGroupName=group, logStreamName="spans",
                        logEvents=[{"timestamp": stop // 1_000_000, "message": json.dumps(span)}])


def _jobs_named(agentcore, name):
    ids, token = [], None
    while True:
        page = agentcore.list_batch_evaluations(**({"nextToken": token} if token else {}))
        ids += [j["batchEvaluationId"] for j in page["batchEvaluations"]
                if j["batchEvaluationName"] == name]
        token = page.get("nextToken")
        if not token:
            return ids


def _groups(logs, name):
    pages = logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name)
    return [g["logGroupName"] for p in pages for g in p["logGroups"] if g["logGroupName"] == name]


def _drop_job(agentcore, job):
    """Delete the job once settled; one never settling raises."""
    deadline = time.monotonic() + 45.0
    while True:
        try:
            state = agentcore.get_batch_evaluation(batchEvaluationId=job)["status"]
            if state in _SETTLED:
                agentcore.delete_batch_evaluation(batchEvaluationId=job)
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"job {job} was still {state!r} at cleanup")
        time.sleep(2.0)


def _missing_ok(undo):
    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return go


def _within(ctx, seconds):
    left = ctx.time_left()
    return seconds if left is None else max(5.0, min(seconds, left - 60.0))


def _until(read, ok, timeout_s, what):
    deadline = time.monotonic() + timeout_s
    gap = 2.0
    value = read()
    while not ok(value):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not within {timeout_s:.0f}s; last {value!r}")
        time.sleep(gap)
        gap = min(gap * 1.5, 15.0)
        value = read()
    return value


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
