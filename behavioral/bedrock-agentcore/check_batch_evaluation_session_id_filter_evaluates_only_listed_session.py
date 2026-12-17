"""batch-evaluation-session-id-filter-evaluates-only-listed-session."""
from __future__ import annotations

import json
import re
import secrets
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluation-session-id-filter-evaluates-only-listed-session"
GROUP = "evaluation"
SERVICES = ["bedrock-agentcore"]

_DONE = {"COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED"}
_TURNS = {
    "a": ("What is the boiling point of water at sea level in Celsius?",
          "At sea level water boils at 100 degrees Celsius."),
    "b": ("How many minutes are there in two hours?", "Two hours hold 120 minutes."),
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait(read, ready, budget_s: float, what: str):
    """Re-read until ``ready(result)``; raise naming the last read once ``budget_s`` is spent."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        result = read()
        if ready(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {result!r}")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _agent_span(service: str, session: str, prompt: str, answer: str) -> str:
    """One OpenTelemetry agent-invocation span carrying its prompt and answer as events."""
    end = time.time_ns()
    begin = end - 1_500_000_000
    return json.dumps({
        "traceId": secrets.token_hex(16),
        "spanId": secrets.token_hex(8),
        "name": "invoke_agent FactsAgent",
        "kind": "INTERNAL",
        "startTimeUnixNano": begin,
        "endTimeUnixNano": end,
        "durationNano": end - begin,
        "status": {"code": "OK"},
        "resource": {"attributes": {"service.name": service}},
        "scope": {"name": "strands.telemetry.tracer", "version": ""},
        "attributes": {
            "session.id": session,
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "FactsAgent",
            "gen_ai.system": "strands-agents",
        },
        "events": [
            {"name": "gen_ai.user.message", "attributes": {"content": json.dumps([{"text": prompt}])}},
            {"name": "gen_ai.choice", "attributes": {"message": answer, "finish_reason": "end_turn"}},
        ],
    })


def _visible_sessions(logs, group: str, since_s: int) -> set:
    """Session ids a Logs Insights query over ``group`` returns; empty while the query is not done."""
    qid = logs.start_query(
        logGroupNames=[group], startTime=since_s - 300, endTime=int(time.time()) + 300,
        queryString="fields attributes.session.id as sid | stats count() by sid",
    )["queryId"]
    out = _wait(lambda: logs.get_query_results(queryId=qid),
                lambda r: r["status"] in ("Complete", "Failed", "Cancelled", "Timeout"),
                90.0, "the Logs Insights query finishing")
    found = set()
    for row in out.get("results", []):
        for cell in row:
            if cell["field"] == "sid":
                found.add(cell["value"])
    return found


def _scored_sessions(logs, group: str) -> set:
    """Session ids the result records in ``group`` name, read from every stream the job wrote."""
    found, token = set(), None
    while True:
        kwargs = {"logGroupName": group}
        if token:
            kwargs["nextToken"] = token
        page = logs.filter_log_events(**kwargs)
        for event in page["events"]:
            attributes = json.loads(event["message"]).get("attributes", {})
            if "session.id" not in attributes:
                raise AssertionError(
                    f"a result record in the job's log group carries no session.id: {sorted(attributes)!r}"
                )
            found.add(attributes["session.id"])
        token = page.get("nextToken")
        if not token:
            return found


def _stop_then_delete(agc, job_id: str, budget_s: float = 120.0) -> None:
    """Stop a job that still runs, wait for its final status, then delete it."""
    try:
        agc.stop_batch_evaluation(batchEvaluationId=job_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ConflictException", "ResourceNotFoundException"):
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = agc.get_batch_evaluation(batchEvaluationId=job_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status in _DONE:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"batch evaluation still {status!r} after {budget_s:.0f}s")
        time.sleep(2)
    _teardown(lambda: agc.delete_batch_evaluation(batchEvaluationId=job_id),
              "ResourceNotFoundException")()


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """With filterConfig.sessionIds naming one of two traced sessions, a batch evaluation counts only
    that session and writes result records for it alone, while the same source without the filter
    takes in both and writes records for each.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-start.html
    """
    agc = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")
    budget = max(240.0, ctx.time_left() - 150)

    group = ctx.unique_name("/sim2real/agc-eval-filter-")
    service = ctx.unique_name("sim2real-facts-")
    sessions = {k: f"sim2real-{k}-{uuid.uuid4().hex}" for k in _TURNS}
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="otel-spans")
    since = int(time.time())
    stamp = int(time.time() * 1000)
    logs.put_log_events(logGroupName=group, logStreamName="otel-spans", logEvents=[
        {"timestamp": stamp, "message": _agent_span(service, sessions[k], *_TURNS[k])}
        for k in sorted(_TURNS)
    ])
    _wait(lambda: _visible_sessions(logs, group, since), lambda s: s >= set(sessions.values()),
          min(300.0, budget / 3), "both sessions becoming queryable")

    source = {"serviceNames": [service], "logGroupNames": [group]}
    jobs, results = {}, {}
    for label, extra in (("all", {}), ("one", {"filterConfig": {"sessionIds": [sessions["a"]]}})):
        results[label] = ctx.unique_name(f"/sim2real/agc-eval-results-{label}-")
        logs.create_log_group(logGroupName=results[label], tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(lambda g=results[label]: logs.delete_log_group(logGroupName=g),
                                 "ResourceNotFoundException"))
        name = ctx.unique_name(f"sim2real_{label}_").replace("-", "_")[:48]
        started = agc.start_batch_evaluation(
            batchEvaluationName=name,
            dataSourceConfig={"cloudWatchLogs": {**source, **extra}},
            evaluators=[{"evaluatorId": "Builtin.Helpfulness"}],
            outputConfig={"cloudWatchConfig": {"resultDestination": "DEDICATED_LOG_GROUP",
                                               "logGroupName": results[label]}},
            clientToken=str(uuid.uuid4()), tags={"sim2real": CHECK},
        )
        jobs[label] = started["batchEvaluationId"]
        ctx.on_cleanup(lambda jid=jobs[label]: _stop_then_delete(agc, jid))
        assert re.fullmatch(re.escape(name) + r"-[a-zA-Z0-9]{10}", jobs[label]), (
            f"the {label} job id is not its name followed by a 10-character suffix"
        )

    final = {
        label: _wait(lambda jid=jid: agc.get_batch_evaluation(batchEvaluationId=jid),
                     lambda r: r["status"] in _DONE, budget / 2, f"the {label} job finishing")
        for label, jid in jobs.items()
    }
    for label, job in final.items():
        assert job["status"] == "COMPLETED", (
            f"the {label} job ended {job['status']!r}: {job.get('errorDetails')!r}"
        )

    whole = final["all"]["evaluationResults"]
    assert whole["totalNumberOfSessions"] == 2, (
        f"without a filter the job took in {whole['totalNumberOfSessions']!r} sessions, not both"
    )
    picked = final["one"]["evaluationResults"]
    assert picked["totalNumberOfSessions"] == 1, (
        f"the session filter let {picked['totalNumberOfSessions']!r} sessions in, not the one listed"
    )
    assert picked["numberOfSessionsCompleted"] == 1, (
        f"the listed session was not the one scored: {picked!r}"
    )
    echoed = final["one"]["dataSourceConfig"]["cloudWatchLogs"]["filterConfig"]["sessionIds"]
    assert echoed == [sessions["a"]], "the filtered job reads back a different session id list"
    for label, group_name in results.items():
        written = final[label]["outputConfig"]["cloudWatchConfig"]["logGroupName"]
        assert written == group_name, f"the {label} job reads back a different result log group"

    both = _wait(lambda: _scored_sessions(logs, results["all"]),
                 lambda found: set(sessions.values()) <= found, 180.0,
                 "result records for both sessions from the unfiltered job")
    assert both == set(sessions.values()), (
        f"the unfiltered job wrote records for {len(both)} session(s), not exactly the two traced"
    )
    only = _wait(lambda: _scored_sessions(logs, results["one"]), bool, 180.0,
                 "result records from the filtered job")
    assert only == {sessions["a"]}, (
        "the filtered job wrote records for "
        f"{sorted(k for k, v in sessions.items() if v in only)!r} of the traced sessions "
        f"and {len(only - set(sessions.values()))} other(s), not for session 'a' alone"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
