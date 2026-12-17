"""batch-evaluation-source-log-group-destination-writes-results-beside-the-spans."""
from __future__ import annotations

import json
import re
import secrets
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluation-source-log-group-destination-writes-results-beside-the-spans"
GROUP = "result-destination"
SERVICES = ["bedrock-agentcore", "logs"]

_EVALUATOR = "Builtin.TrajectoryExactOrderMatch"
_TOOLS = ["read_meter", "post_invoice"]
_DONE = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED")
_SCOPE = {"name": "opentelemetry.instrumentation.utility_desk", "version": "1.0"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own ``not_found`` codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, budget_s: float, what: str):
    """Call ``read()`` until ``done`` accepts its answer; raise naming ``what`` past ``budget_s``."""
    deadline = time.monotonic() + budget_s
    pause = 0.5
    while True:
        answer = read()
        if done(answer):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last answer {answer!r}")
        time.sleep(pause)
        pause = min(2.0, pause * 2)


def _session_spans(service: str, session: str, request: str, answer: str) -> list[str]:
    """One agent turn of ``session``: an invoke_agent span and one execute_tool child per tool."""
    trace, root = secrets.token_hex(16), secrets.token_hex(8)
    finished = time.time_ns()
    resource = {"attributes": {"service.name": service}}
    lines = [{
        "resource": resource, "scope": _SCOPE, "traceId": trace, "spanId": root,
        "name": "invoke_agent UtilityDesk", "kind": "INTERNAL", "status": {"code": "OK"},
        "startTimeUnixNano": finished - 5_000_000_000, "endTimeUnixNano": finished,
        "attributes": {
            "session.id": session, "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "UtilityDesk", "gen_ai.task.input": request,
            "gen_ai.task.output": answer,
        },
    }]
    for step, tool in enumerate(_TOOLS):
        child = secrets.token_hex(8)
        begun = finished - 4_000_000_000 + step * 1_000_000_000
        lines.append({
            "resource": resource, "scope": _SCOPE, "traceId": trace, "spanId": child,
            "parentSpanId": root, "name": f"execute_tool {tool}", "kind": "INTERNAL",
            "status": {"code": "OK"}, "startTimeUnixNano": begun,
            "endTimeUnixNano": begun + 300_000_000,
            "attributes": {
                "session.id": session, "gen_ai.operation.name": "execute_tool",
                "gen_ai.tool.name": tool, "gen_ai.tool.call.id": f"call-{child}",
                "gen_ai.tool.call.arguments": json.dumps({"meter": step + 7}),
                "gen_ai.tool.call.result": json.dumps({"status": "done"}),
            },
        })
    return [json.dumps(line) for line in lines]


def _searchable_rows(logs, group: str, since_s: int) -> int:
    """How many events a finished Logs Insights query over ``group`` returns."""
    query_id = logs.start_query(
        logGroupNames=[group], startTime=since_s - 600, endTime=int(time.time()) + 600,
        queryString="fields @message | limit 100",
    )["queryId"]
    finished = _wait_for(lambda: logs.get_query_results(queryId=query_id),
                         lambda r: r["status"] in ("Complete", "Failed", "Cancelled", "Timeout"),
                         90, "the Logs Insights query to finish")
    assert finished["status"] == "Complete", f"the Logs Insights query ended {finished['status']!r}"
    return len(finished["results"])


def _retire_job(agc, job_id: str) -> None:
    """Delete the batch evaluation once it is terminal and wait until it no longer reads back."""
    _wait_for(lambda: agc.get_batch_evaluation(batchEvaluationId=job_id)["status"],
              lambda s: s in _DONE, 600, f"batch evaluation {job_id} to finish before its delete")
    agc.delete_batch_evaluation(batchEvaluationId=job_id)

    def gone() -> bool:
        try:
            agc.get_batch_evaluation(batchEvaluationId=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _wait_for(gone, bool, 120, f"batch evaluation {job_id} to disappear after its delete")


def _all_records(logs, group: str) -> list[dict]:
    """Every event of ``group`` parsed as JSON, across all of its streams."""
    records = []
    for page in logs.get_paginator("filter_log_events").paginate(logGroupName=group):
        records.extend(json.loads(event["message"]) for event in page["events"])
    return records


def _results_of(records: list[dict]) -> list[dict]:
    """The evaluation result records among ``records``."""
    return [r for r in records if r.get("name") == "gen_ai.evaluation.result"]


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With resultDestination SOURCE_LOG_GROUP a batch evaluation writes each session's result
    back into the log group its spans were read from, beside the spans, which stay as written.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-start.html
    """
    agc = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")

    source = ctx.unique_name("/sim2real/xsvc-agc-srcdest-")
    logs.create_log_group(logGroupName=source, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=source), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=source, logStreamName="agent-spans")

    service = ctx.unique_name("sim2real-utility-desk-")
    session = f"sim2real-{uuid.uuid4().hex}"
    since = int(time.time())
    lines = _session_spans(service, session, "Send the March invoice for meter 7.",
                           "The March invoice for meter 7 is posted.")
    stamp = int(time.time() * 1000)
    logs.put_log_events(logGroupName=source, logStreamName="agent-spans",
                        logEvents=[{"timestamp": stamp, "message": line} for line in lines])
    _wait_for(lambda: _searchable_rows(logs, source, since), lambda n: n == len(lines),
              240, f"all {len(lines)} span events to become searchable")

    job_name = "Sim2RealSrcDest" + uuid.uuid4().hex[:12]
    started = agc.start_batch_evaluation(
        batchEvaluationName=job_name,
        evaluators=[{"evaluatorId": _EVALUATOR}],
        dataSourceConfig={"cloudWatchLogs": {
            "serviceNames": [service], "logGroupNames": [source],
            "filterConfig": {"sessionIds": [session]},
        }},
        evaluationMetadata={"sessionMetadata": [{
            "sessionId": session,
            "groundTruth": {"inline": {"expectedTrajectory": {"toolNames": list(_TOOLS)}}},
        }]},
        outputConfig={"cloudWatchConfig": {"resultDestination": "SOURCE_LOG_GROUP"}},
        clientToken=str(uuid.uuid4()),
    )
    job_id = started["batchEvaluationId"]
    ctx.on_cleanup(_teardown(lambda: _retire_job(agc, job_id), "ResourceNotFoundException"))
    assert re.fullmatch(re.escape(job_name) + r"-[a-zA-Z0-9]{10}", job_id), (
        f"StartBatchEvaluation returned a {len(job_id)}-character batchEvaluationId that is not "
        f"the job name followed by '-' and 10 alphanumerics"
    )

    finished = _wait_for(lambda: agc.get_batch_evaluation(batchEvaluationId=job_id),
                         lambda j: j["status"] in _DONE, min(600.0, ctx.time_left() - 120),
                         "the batch evaluation to reach a terminal status")
    assert finished["status"] == "COMPLETED", (
        f"the batch evaluation ended {finished['status']!r} with errors {finished.get('errorDetails')!r}"
    )
    destination = finished["outputConfig"]["cloudWatchConfig"]["resultDestination"]
    assert destination == "SOURCE_LOG_GROUP", (
        f"the job reports resultDestination {destination!r}, expected 'SOURCE_LOG_GROUP'"
    )

    records = _wait_for(lambda: _all_records(logs, source), lambda r: len(_results_of(r)) >= 1,
                        120, "the session's result to arrive in the source log group")
    found = _results_of(records)
    assert len(found) == 1, f"the source log group holds {len(found)} result records, expected 1"
    attrs = found[0]["attributes"]
    assert (attrs["session.id"], attrs["gen_ai.evaluation.name"]) == (session, _EVALUATOR), (
        f"the result in the source log group is for evaluator {attrs['gen_ai.evaluation.name']!r} and "
        f"{'the' if attrs['session.id'] == session else 'another'} session; expected {_EVALUATOR!r} "
        "and the evaluated session"
    )
    assert attrs["aws.bedrock_agentcore.evaluation_job.run_id"] == job_id, (
        "the result in the source log group carries a run id other than the job's own id"
    )
    assert attrs["gen_ai.evaluation.score.value"] == 1.0, (
        f"tools run in the expected order scored {attrs['gen_ai.evaluation.score.value']!r}, expected 1.0"
    )
    spans = [r for r in records if r.get("traceId") and r.get("spanId")]
    assert sorted(json.dumps(s, sort_keys=True) for s in spans) == sorted(
        json.dumps(json.loads(line), sort_keys=True) for line in lines), (
        f"the source log group holds {len(spans)} span records after the job, "
        f"expected the {len(lines)} spans as written"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
