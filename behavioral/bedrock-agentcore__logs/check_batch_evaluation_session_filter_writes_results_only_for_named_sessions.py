"""batch-evaluation-session-filter-writes-results-only-for-named-sessions."""
from __future__ import annotations

import json
import re
import secrets
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluation-session-filter-writes-results-only-for-named-sessions"
GROUP = "session-selection"
SERVICES = ["bedrock-agentcore", "logs"]

_EVALUATOR = "Builtin.TrajectoryExactOrderMatch"
_TOOLS = ["find_booking", "issue_ticket"]
_DONE = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED")
_SCOPE = {"name": "opentelemetry.instrumentation.travel_desk", "version": "1.0"}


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
        "name": "invoke_agent TravelDesk", "kind": "INTERNAL", "status": {"code": "OK"},
        "startTimeUnixNano": finished - 5_000_000_000, "endTimeUnixNano": finished,
        "attributes": {
            "session.id": session, "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "TravelDesk", "gen_ai.task.input": request,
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
                "gen_ai.tool.call.arguments": json.dumps({"booking": step + 40}),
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


def _result_records(logs, group: str, stream: str) -> list[dict]:
    """Every evaluation result record in ``stream`` of ``group``, parsed."""
    records = []
    pages = logs.get_paginator("filter_log_events").paginate(logGroupName=group, logStreamNames=[stream])
    for page in pages:
        records.extend(json.loads(event["message"]) for event in page["events"])
    return records


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch evaluation filtered to two of three traced sessions writes one result per filtered
    session to the chosen result log group and none for the third, though its ground truth was
    supplied and a job filtered to that session alone writes its result to the same group.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-start.html
    """
    agc = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")

    source = ctx.unique_name("/sim2real/xsvc-agc-filter-src-")
    results = ctx.unique_name("/sim2real/xsvc-agc-filter-out-")
    for group in (source, results):
        logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                                 "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=source, logStreamName="agent-spans")

    service = ctx.unique_name("sim2real-travel-desk-")
    picked = [f"sim2real-{uuid.uuid4().hex}" for _ in range(2)]
    left_out = f"sim2real-{uuid.uuid4().hex}"
    since = int(time.time())
    lines = []
    for number, session in enumerate([*picked, left_out]):
        lines += _session_spans(service, session, f"Rebook trip {number + 1} for Friday.",
                                f"Trip {number + 1} is rebooked for Friday.")
    stamp = int(time.time() * 1000)
    logs.put_log_events(logGroupName=source, logStreamName="agent-spans",
                        logEvents=[{"timestamp": stamp, "message": line} for line in lines])
    _wait_for(lambda: _searchable_rows(logs, source, since), lambda n: n == len(lines),
              240, f"all {len(lines)} span events to become searchable")

    truth = {"inline": {"expectedTrajectory": {"toolNames": list(_TOOLS)}}}

    def evaluate(prefix: str, sessions: list[str]) -> tuple[str, dict]:
        """Start a job over ``sessions`` of the source group; return its id and its completed record."""
        name = prefix + uuid.uuid4().hex[:12]
        started = agc.start_batch_evaluation(
            batchEvaluationName=name,
            evaluators=[{"evaluatorId": _EVALUATOR}],
            dataSourceConfig={"cloudWatchLogs": {
                "serviceNames": [service], "logGroupNames": [source],
                "filterConfig": {"sessionIds": list(sessions)},
            }},
            evaluationMetadata={"sessionMetadata": [
                {"sessionId": session, "groundTruth": truth} for session in [*picked, left_out]
            ]},
            outputConfig={"cloudWatchConfig": {"logGroupName": results}},
            clientToken=str(uuid.uuid4()),
        )
        job_id = started["batchEvaluationId"]
        ctx.on_cleanup(_teardown(lambda: _retire_job(agc, job_id), "ResourceNotFoundException"))
        assert re.fullmatch(re.escape(name) + r"-[a-zA-Z0-9]{10}", job_id), (
            f"StartBatchEvaluation returned a {len(job_id)}-character batchEvaluationId that is not "
            f"the job name followed by '-' and 10 alphanumerics"
        )
        finished = _wait_for(lambda: agc.get_batch_evaluation(batchEvaluationId=job_id),
                             lambda j: j["status"] in _DONE, min(600.0, ctx.time_left() - 120),
                             f"batch evaluation over {len(sessions)} session(s) to reach a terminal status")
        assert finished["status"] == "COMPLETED", (
            f"the batch evaluation ended {finished['status']!r} with errors {finished.get('errorDetails')!r}"
        )
        return job_id, finished

    job_id, finished = evaluate("Sim2RealFilter", picked)
    counts = finished["evaluationResults"]
    assert (counts["totalNumberOfSessions"], counts["numberOfSessionsCompleted"]) == (2, 2), (
        f"a filter naming 2 sessions gave totalNumberOfSessions={counts['totalNumberOfSessions']!r} "
        f"and numberOfSessionsCompleted={counts['numberOfSessionsCompleted']!r}, expected 2 and 2"
    )
    destination = finished["outputConfig"]["cloudWatchConfig"]
    assert destination["logGroupName"] == results, (
        f"the job reports result log group {destination['logGroupName']!r}, expected {results!r}"
    )

    stream = destination["logStreamName"]
    assert stream == f"run-{job_id}", (
        f"the job reports a {len(stream)}-character result log stream, expected 'run-' and the job's own id"
    )
    records = _wait_for(lambda: _result_records(logs, results, stream), lambda r: len(r) >= 2,
                        120, "the per-session results to arrive in the result log group")
    scored = sorted(r["attributes"]["session.id"] for r in records)
    assert scored == sorted(picked), (
        f"the result log group holds results for {len(scored)} session(s), "
        f"{sum(s in picked for s in scored)} of them filtered; expected exactly the 2 filtered sessions"
    )

    # Control on the same spans and destination: a job filtered to the left-out session alone does
    # write its result, so that session had a delivery path the first job's filter withheld.
    control_id, control = evaluate("Sim2RealControl", [left_out])
    control_stream = control["outputConfig"]["cloudWatchConfig"]["logStreamName"]
    assert control_stream == f"run-{control_id}", (
        f"the control job reports a {len(control_stream)}-character result log stream, "
        f"expected 'run-' and its own id"
    )
    delivered = _wait_for(lambda: _result_records(logs, results, control_stream), lambda r: len(r) >= 1,
                          120, "the left-out session's result to arrive from the control job")
    assert [r["attributes"]["session.id"] for r in delivered] == [left_out], (
        f"the control job wrote {len(delivered)} result(s), expected one for the left-out session"
    )

    # Re-read the first job's stream after the control's result arrived: it still lacks that session.
    again = sorted(r["attributes"]["session.id"] for r in _result_records(logs, results, stream))
    assert again == sorted(picked), (
        f"after the control's result arrived, the first job's stream holds {len(again)} result(s), "
        f"{sum(s == left_out for s in again)} for the left-out session; expected only the 2 filtered sessions"
    )
    for record in records:
        attrs = record["attributes"]
        assert (attrs["gen_ai.evaluation.name"], attrs["aws.bedrock_agentcore.evaluation_job.run_id"]) == (
            _EVALUATOR, job_id), (
            f"a result names evaluator {attrs['gen_ai.evaluation.name']!r} and a run id that "
            f"{'matches' if attrs['aws.bedrock_agentcore.evaluation_job.run_id'] == job_id else 'differs from'} "
            f"the job; expected {_EVALUATOR!r} and the job's own id"
        )
        assert attrs["gen_ai.evaluation.score.value"] == 1.0, (
            f"a session whose tools ran in the expected order scored "
            f"{attrs['gen_ai.evaluation.score.value']!r}, expected 1.0"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
