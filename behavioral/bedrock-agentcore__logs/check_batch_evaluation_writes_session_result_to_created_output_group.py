"""batch-evaluation-writes-session-result-to-created-output-group."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluation-writes-session-result-to-created-output-group"
GROUP = "evaluations"
SERVICES = ["bedrock-agentcore", "logs"]

_TERMINAL = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED")
_EVALUATOR = "Builtin.Helpfulness"


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch evaluation over spans in a caller's log group creates its absent dedicated output
    group and writes there a scored result event naming the evaluated session.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-start.html
    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-results.html
    """
    agentcore = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")
    stem = ctx.unique_name("sim2real-xsvc-beval-")
    source_group = f"/sim2real/{stem}/traces"
    output_group = f"/sim2real/{stem}/results"
    service_name = f"{stem}.DEFAULT"
    session_id = f"sess-{uuid.uuid4().hex}"

    logs.create_log_group(logGroupName=source_group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=source_group),
                             "ResourceNotFoundException"))
    # The service creates the output group itself; this reaps it whether or not it appears.
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=output_group),
                             "ResourceNotFoundException"))
    assert _group_names(logs, output_group) == [], (
        f"output group {output_group!r} exists before the evaluation started"
    )
    trace_id = _write_session(logs, source_group, service_name, session_id)

    name = "evalrun_" + uuid.uuid4().hex[:20]
    started = agentcore.start_batch_evaluation(
        batchEvaluationName=name,
        evaluators=[{"evaluatorId": _EVALUATOR}],
        dataSourceConfig={"cloudWatchLogs": {
            "serviceNames": [service_name],
            "logGroupNames": [source_group],
        }},
        outputConfig={"cloudWatchConfig": {"logGroupName": output_group}},
        clientToken=uuid.uuid4().hex + uuid.uuid4().hex[:8],
        tags={"sim2real": CHECK},
    )
    job_id = started["batchEvaluationId"]
    ctx.on_cleanup(lambda: _delete_job(agentcore, job_id))

    final = _poll(lambda: agentcore.get_batch_evaluation(batchEvaluationId=job_id),
                  lambda r: r["status"] in _TERMINAL, timeout_s=_budget(ctx, 600.0),
                  description="batch evaluation reached a terminal status")
    summary = {k: final.get(k) for k in ("status", "evaluationResults", "errorDetails",
                                         "outputConfig")}
    assert final["status"] == "COMPLETED", f"job ended {json.dumps(summary, default=str)}"
    results = final["evaluationResults"]
    assert results["totalNumberOfSessions"] == 1 and results["numberOfSessionsCompleted"] == 1, (
        f"expected the one written session discovered and completed, got {results!r}"
    )
    out = final["outputConfig"]["cloudWatchConfig"]
    assert out["logGroupName"] == output_group, f"outputConfig named {out!r}"

    assert _group_names(logs, output_group) == [output_group], (
        f"the dedicated output group {output_group!r} was not created"
    )
    events = _poll(lambda: _events(logs, output_group), bool, timeout_s=_budget(ctx, 120.0),
                   description="a result event reached the output group")
    records = [json.loads(e) for e in events]
    scored = [r for r in records if r.get("attributes", {}).get("session.id") == session_id]
    assert len(scored) == 1, (
        f"expected one result event for session {session_id!r}, got {len(scored)}: {records[:3]!r}"
    )
    record = scored[0]
    attributes = record["attributes"]
    assert record.get("name") == "gen_ai.evaluation.result", f"event name {record.get('name')!r}"
    assert record.get("traceId") == trace_id, (
        f"the result names trace {record.get('traceId')!r}, the written span was {trace_id!r}"
    )
    assert attributes.get("gen_ai.evaluation.name") == _EVALUATOR, (
        f"the result names evaluator {attributes.get('gen_ai.evaluation.name')!r}"
    )
    assert record["resource"]["attributes"].get("service.name") == service_name, (
        f"the result's resource is {record['resource']!r}, expected service {service_name!r}"
    )
    average = results["evaluatorSummaries"][0]["statistics"]["averageScore"]
    assert attributes.get("gen_ai.evaluation.score.value") == average, (
        f"the event scored {attributes.get('gen_ai.evaluation.score.value')!r}, the job summary "
        f"averaged {average!r} over its one session"
    )
    label = attributes.get("gen_ai.evaluation.score.label")
    assert isinstance(label, str) and label, f"the result carries score label {label!r}"
    streams = logs.describe_log_streams(logGroupName=output_group)["logStreams"]
    assert [s["logStreamName"] for s in streams] == [f"run-{job_id}"], (
        f"the output group holds streams {[s['logStreamName'] for s in streams]!r}, expected "
        "one named after the run"
    )
    assert out["logStreamName"] == f"run-{job_id}", f"outputConfig named stream {out!r}"


def _write_session(logs, group, service_name, session_id):
    """One invoke_agent span, OpenTelemetry GenAI convention, in the source group's spans stream."""
    logs.create_log_stream(logGroupName=group, logStreamName="spans")
    now_ns = time.time_ns()
    trace_id = uuid.uuid4().hex
    span = {
        "resource": {"attributes": {"service.name": service_name}},
        "scope": {"name": "opentelemetry.instrumentation.custom_agent"},
        "traceId": trace_id,
        "spanId": uuid.uuid4().hex[:16],
        "name": "invoke_agent travel_helper",
        "kind": "INTERNAL",
        "startTimeUnixNano": now_ns - 2_000_000_000,
        "endTimeUnixNano": now_ns,
        "durationNano": 2_000_000_000,
        "attributes": {
            "session.id": session_id,
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "travel_helper",
            "gen_ai.task.input": "What is the capital city of France?",
            "gen_ai.task.output": "The capital city of France is Paris.",
        },
        "status": {"code": "OK"},
    }
    logs.put_log_events(logGroupName=group, logStreamName="spans", logEvents=[
        {"timestamp": now_ns // 1_000_000, "message": json.dumps(span)},
    ])
    return trace_id


def _group_names(logs, name):
    pages = logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name)
    return [g["logGroupName"] for p in pages for g in p["logGroups"] if g["logGroupName"] == name]


def _events(logs, group):
    pages = logs.get_paginator("filter_log_events").paginate(logGroupName=group)
    return [e["message"] for p in pages for e in p["events"]]


def _delete_job(agentcore, job_id):
    """Delete the job once terminal; a job that never settles raises."""
    deadline = time.monotonic() + 45.0
    while True:
        try:
            status = agentcore.get_batch_evaluation(batchEvaluationId=job_id)["status"]
            if status in _TERMINAL:
                agentcore.delete_batch_evaluation(batchEvaluationId=job_id)
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"batch evaluation {job_id} still {status!r} at teardown")
        time.sleep(2.0)


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _budget(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 60.0))


def _poll(probe, done, *, timeout_s, description):
    deadline = time.monotonic() + timeout_s
    delay = 2.0
    last = probe()
    while not done(last):
        if time.monotonic() > deadline:
            raise AssertionError(f"{description}: not within {timeout_s:.0f}s; last {last!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 15.0)
        last = probe()
    return last


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
