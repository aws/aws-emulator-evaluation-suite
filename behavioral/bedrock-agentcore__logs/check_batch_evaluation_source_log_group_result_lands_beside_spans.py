"""batch-evaluation-source-log-group-result-lands-beside-spans."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluation-source-log-group-result-lands-beside-spans"
GROUP = "evaluations"
SERVICES = ["bedrock-agentcore", "logs"]

_DONE = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED")
_JUDGE = "Builtin.Helpfulness"


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With resultDestination SOURCE_LOG_GROUP, the session's scored result is written into the
    log group its spans were read from, in a run-named stream beside the untouched spans stream.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-start.html
    """
    agentcore = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")
    base = ctx.unique_name("sim2real-xsvc-bsrc-")
    trace_group = f"/sim2real/{base}/agent"
    service = f"{base}.DEFAULT"
    session = f"conv-{uuid.uuid4().hex}"

    logs.create_log_group(logGroupName=trace_group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda: logs.delete_log_group(logGroupName=trace_group)))
    trace = _put_span(logs, trace_group, service, session)

    job = agentcore.start_batch_evaluation(
        batchEvaluationName="srcdest_" + uuid.uuid4().hex[:16],
        evaluators=[{"evaluatorId": _JUDGE}],
        dataSourceConfig={"cloudWatchLogs": {"serviceNames": [service],
                                             "logGroupNames": [trace_group]}},
        outputConfig={"cloudWatchConfig": {"resultDestination": "SOURCE_LOG_GROUP"}},
        tags={"sim2real": CHECK},
    )["batchEvaluationId"]
    ctx.on_cleanup(lambda: _remove_job(agentcore, job))

    got = _wait(lambda: agentcore.get_batch_evaluation(batchEvaluationId=job),
                lambda r: r["status"] in _DONE, _cap(ctx, 600.0), "the job settled")
    assert got["status"] == "COMPLETED", (
        f"job ended {got['status']!r}: {got.get('errorDetails')!r} {got.get('evaluationResults')!r}"
    )
    counts = got["evaluationResults"]
    assert (counts["totalNumberOfSessions"], counts["numberOfSessionsCompleted"]) == (1, 1), (
        f"the one written session was not the one evaluated: {counts!r}"
    )
    dest = got["outputConfig"]["cloudWatchConfig"]
    assert dest.get("resultDestination") == "SOURCE_LOG_GROUP", f"outputConfig read {dest!r}"

    run_stream = f"run-{job}"
    names = _wait(lambda: _streams(logs, trace_group), lambda n: run_stream in n,
                  _cap(ctx, 120.0), f"stream {run_stream} appeared in the trace group")
    assert names == sorted(["spans", run_stream]), (
        f"the trace group holds streams {names!r}, expected the spans stream and {run_stream!r}"
    )

    found = _wait(lambda: _for_session(_messages(logs, trace_group, run_stream), session), bool,
                  _cap(ctx, 120.0), f"a result for the session reached stream {run_stream}")
    assert len(found) == 1, f"{len(found)} results for session {session!r}: {found[:3]!r}"
    result = found[0]
    assert result.get("name") == "gen_ai.evaluation.result", f"event named {result.get('name')!r}"
    assert result.get("traceId") == trace, f"result traced {result.get('traceId')!r}, not {trace!r}"
    assert result["attributes"].get("gen_ai.evaluation.name") == _JUDGE, (
        f"result scored by {result['attributes'].get('gen_ai.evaluation.name')!r}"
    )
    mean = counts["evaluatorSummaries"][0]["statistics"]["averageScore"]
    assert result["attributes"].get("gen_ai.evaluation.score.value") == mean, (
        f"result scored {result['attributes'].get('gen_ai.evaluation.score.value')!r}, summary {mean!r}"
    )

    spans = _messages(logs, trace_group, "spans")
    assert [s.get("traceId") for s in spans] == [trace], (
        f"the spans stream now holds {len(spans)} records: {spans!r}"
    )


def _put_span(logs, group, service, session):
    """Write one OpenTelemetry GenAI invoke_agent span to the group's spans stream."""
    logs.create_log_stream(logGroupName=group, logStreamName="spans")
    end = time.time_ns()
    trace = uuid.uuid4().hex
    record = {
        "resource": {"attributes": {"service.name": service}},
        "scope": {"name": "opentelemetry.instrumentation.custom_agent"},
        "traceId": trace,
        "spanId": uuid.uuid4().hex[16:],
        "name": "invoke_agent recipe_helper",
        "kind": "INTERNAL",
        "startTimeUnixNano": end - 1_500_000_000,
        "endTimeUnixNano": end,
        "durationNano": 1_500_000_000,
        "attributes": {
            "session.id": session,
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "recipe_helper",
            "gen_ai.task.input": "How many minutes should I boil an egg for a soft yolk?",
            "gen_ai.task.output": "Boil it for about six minutes for a soft, runny yolk.",
        },
        "status": {"code": "OK"},
    }
    logs.put_log_events(logGroupName=group, logStreamName="spans",
                        logEvents=[{"timestamp": end // 1_000_000, "message": json.dumps(record)}])
    return trace


def _streams(logs, group):
    pages = logs.get_paginator("describe_log_streams").paginate(logGroupName=group)
    return sorted(s["logStreamName"] for p in pages for s in p["logStreams"])


def _messages(logs, group, stream):
    pages = logs.get_paginator("filter_log_events").paginate(
        logGroupName=group, logStreamNames=[stream])
    return [json.loads(e["message"]) for p in pages for e in p["events"]]


def _for_session(records, session):
    return [m for m in records if m.get("attributes", {}).get("session.id") == session]


def _remove_job(agentcore, job):
    """Delete the job after it settles; one still running at the deadline raises."""
    deadline = time.monotonic() + 45.0
    while True:
        try:
            state = agentcore.get_batch_evaluation(batchEvaluationId=job)["status"]
            if state in _DONE:
                agentcore.delete_batch_evaluation(batchEvaluationId=job)
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"job {job} still {state!r} when cleanup ran")
        time.sleep(2.0)


def _gone_ok(undo):
    def call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return call


def _cap(ctx, seconds):
    left = ctx.time_left()
    return seconds if left is None else max(5.0, min(seconds, left - 60.0))


def _wait(read, ok, timeout_s, what):
    deadline = time.monotonic() + timeout_s
    pause = 2.0
    seen = read()
    while not ok(seen):
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not within {timeout_s:.0f}s; last {seen!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 15.0)
        seen = read()
    return seen


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
