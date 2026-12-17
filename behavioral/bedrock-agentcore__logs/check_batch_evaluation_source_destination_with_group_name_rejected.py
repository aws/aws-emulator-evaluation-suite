"""batch-evaluation-source-destination-with-group-name-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluation-source-destination-with-group-name-rejected"
GROUP = "evaluations"
SERVICES = ["bedrock-agentcore", "logs"]

_FINAL = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED")
_CONFLICT_MESSAGE = (
    "logGroupName must not be specified when resultDestination is SOURCE_LOG_GROUP; "
    "results are written to each session's source log group."
)


def _refusal(call):
    """(code, message) of the refusal ``call`` raises; a call that succeeds raises instead."""
    try:
        reply = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {reply!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """SOURCE_LOG_GROUP with a logGroupName is refused and creates neither job nor group; the same
    request without logGroupName runs and writes its result stream into the trace group.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-start.html
    """
    agentcore = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")
    tag = ctx.unique_name("sim2real-xsvc-bsgn-")
    trace_group = f"/sim2real/{tag}/telemetry"
    named_group = f"/sim2real/{tag}/named-results"
    service = f"{tag}.DEFAULT"

    logs.create_log_group(logGroupName=trace_group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_not_found_ok(lambda: logs.delete_log_group(logGroupName=trace_group)))
    ctx.on_cleanup(_not_found_ok(lambda: logs.delete_log_group(logGroupName=named_group)))
    _emit_span(logs, trace_group, service)

    job_name = "srcgrp_" + uuid.uuid4().hex[:20]

    def start(**destination):
        return agentcore.start_batch_evaluation(
            batchEvaluationName=job_name,
            evaluators=[{"evaluatorId": "Builtin.Helpfulness"}],
            dataSourceConfig={"cloudWatchLogs": {"serviceNames": [service],
                                                 "logGroupNames": [trace_group]}},
            outputConfig={"cloudWatchConfig": {"resultDestination": "SOURCE_LOG_GROUP",
                                               **destination}},
            tags={"sim2real": CHECK},
        )

    code, message = _refusal(lambda: start(logGroupName=named_group))
    assert code == "ValidationException", f"the combination was refused with {code!r}"
    assert message == _CONFLICT_MESSAGE, f"the refusal read {message!r}"
    assert _listed(agentcore, job_name) == [], "the refused request left a job behind"
    assert _exists(logs, named_group) is False, f"the refused request created {named_group!r}"
    assert _stream_names(logs, trace_group) == ["spans"], (
        f"the refused request wrote to the trace group: {_stream_names(logs, trace_group)!r}"
    )

    job = start()["batchEvaluationId"]
    ctx.on_cleanup(lambda: _delete_settled(agentcore, job))
    status = _poll(lambda: agentcore.get_batch_evaluation(batchEvaluationId=job)["status"],
                   lambda s: s in _FINAL, _deadline(ctx, 600.0), "the accepted job settled")
    assert status == "COMPLETED", f"the accepted job ended {status!r}"
    names = _poll(lambda: _stream_names(logs, trace_group), lambda n: len(n) > 1,
                  _deadline(ctx, 120.0), "a result stream joined the trace group")
    assert names == sorted(["spans", f"run-{job}"]), (
        f"the trace group holds {names!r}, expected the spans stream and run-{job}"
    )
    assert _exists(logs, named_group) is False, f"{named_group!r} appeared after the job ran"


def _emit_span(logs, group, service):
    """Put one invoke_agent span, OpenTelemetry GenAI convention, in the group's spans stream."""
    logs.create_log_stream(logGroupName=group, logStreamName="spans")
    finished = time.time_ns()
    span = {
        "resource": {"attributes": {"service.name": service}},
        "scope": {"name": "opentelemetry.instrumentation.custom_agent"},
        "traceId": uuid.uuid4().hex,
        "spanId": uuid.uuid4().hex[4:20],
        "name": "invoke_agent weather_desk",
        "kind": "INTERNAL",
        "startTimeUnixNano": finished - 3_000_000_000,
        "endTimeUnixNano": finished,
        "durationNano": 3_000_000_000,
        "attributes": {
            "session.id": f"visit-{uuid.uuid4().hex}",
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "weather_desk",
            "gen_ai.task.input": "At what temperature in Celsius does water freeze?",
            "gen_ai.task.output": "Water freezes at zero degrees Celsius.",
        },
        "status": {"code": "OK"},
    }
    logs.put_log_events(logGroupName=group, logStreamName="spans", logEvents=[
        {"timestamp": finished // 1_000_000, "message": json.dumps(span)}])


def _listed(agentcore, name):
    found, token = [], None
    while True:
        page = agentcore.list_batch_evaluations(**({"nextToken": token} if token else {}))
        found += [j["batchEvaluationId"] for j in page["batchEvaluations"]
                  if j["batchEvaluationName"] == name]
        token = page.get("nextToken")
        if not token:
            return found


def _exists(logs, name):
    pages = logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name)
    return any(g["logGroupName"] == name for p in pages for g in p["logGroups"])


def _stream_names(logs, group):
    pages = logs.get_paginator("describe_log_streams").paginate(logGroupName=group)
    return sorted(s["logStreamName"] for p in pages for s in p["logStreams"])


def _delete_settled(agentcore, job):
    """Delete the job after it settles; raise if it does not settle in time."""
    deadline = time.monotonic() + 45.0
    while True:
        try:
            status = agentcore.get_batch_evaluation(batchEvaluationId=job)["status"]
            if status in _FINAL:
                agentcore.delete_batch_evaluation(batchEvaluationId=job)
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"job {job} still {status!r} at cleanup")
        time.sleep(2.0)


def _not_found_ok(undo):
    def invoke():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return invoke


def _deadline(ctx, seconds):
    left = ctx.time_left()
    return seconds if left is None else max(5.0, min(seconds, left - 60.0))


def _poll(read, ok, timeout_s, what):
    stop = time.monotonic() + timeout_s
    wait = 2.0
    value = read()
    while not ok(value):
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: not within {timeout_s:.0f}s; last {value!r}")
        time.sleep(wait)
        wait = min(wait * 1.5, 15.0)
        value = read()
    return value


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
