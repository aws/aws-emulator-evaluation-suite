"""batch-evaluation-scores-each-discovered-session-with-each-evaluator."""
from __future__ import annotations

import json
import secrets
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluation-scores-each-discovered-session-with-each-evaluator"
GROUP = "evaluation"
SERVICES = ["bedrock-agentcore"]

_BUDGET_S = 1500
_EVALUATORS = ["Builtin.Helpfulness", "Builtin.GoalSuccessRate"]
_FINISHED = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED")
_TURNS = {
    "tides": ("When is high tide at the north pier tomorrow?",
              "High tide at the north pier tomorrow is at 6:40 in the morning."),
    "ferry": ("Does the island ferry run on public holidays?",
              "Yes, the island ferry keeps its weekend timetable on public holidays."),
    "museum": ("What time does the maritime museum close on Sundays?",
               "The maritime museum closes at five in the afternoon on Sundays."),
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


def _wait(read, done, budget_s: float, what: str):
    """Read until ``done(value)``; raise naming the last value when the budget runs out."""
    end = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > end:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _agent_span(service: str, session: str, topic: str, end_ns: int) -> dict:
    """One traced agent turn, prompt and answer carried as span events."""
    prompt, answer = _TURNS[topic]
    return {
        "resource": {"attributes": {"service.name": service}},
        "scope": {"name": "strands.telemetry.tracer", "version": ""},
        "traceId": secrets.token_hex(16),
        "spanId": secrets.token_hex(8),
        "name": "invoke_agent HarbourGuide",
        "kind": "INTERNAL",
        "startTimeUnixNano": end_ns - 1_500_000_000,
        "endTimeUnixNano": end_ns,
        "durationNano": 1_500_000_000,
        "status": {"code": "OK"},
        "attributes": {
            "session.id": session,
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "HarbourGuide",
            "gen_ai.system": "strands-agents",
        },
        "events": [
            {"name": "gen_ai.user.message", "attributes": {"content": json.dumps([{"text": prompt}])}},
            {"name": "gen_ai.choice", "attributes": {"message": answer, "finish_reason": "end_turn"}},
        ],
    }


def _searchable(logs, group: str, since_s: int, budget_s: float) -> None:
    """Wait until Logs Insights returns the spans written to ``group``."""

    def rows():
        qid = logs.start_query(logGroupNames=[group], startTime=since_s - 600,
                               endTime=int(time.time()) + 600, queryString="fields @message | limit 10")["queryId"]
        done = _wait(lambda: logs.get_query_results(queryId=qid),
                     lambda r: r["status"] in ("Complete", "Failed", "Cancelled", "Timeout"), 60,
                     "the Logs Insights query finishing")
        return len(done["results"]) if done["status"] == "Complete" else 0

    _wait(rows, lambda n: n >= 3, budget_s, "all three spans searchable in Logs Insights")


def _drop_job(agc, job_id: str) -> None:
    """Delete the batch evaluation once it is finished; raise if it never finishes."""
    end = time.monotonic() + 240
    while True:
        try:
            status = agc.get_batch_evaluation(batchEvaluationId=job_id)["status"]
            if status in _FINISHED:
                agc.delete_batch_evaluation(batchEvaluationId=job_id)
                return
            if status != "STOPPING":
                agc.stop_batch_evaluation(batchEvaluationId=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"batch evaluation still {status!r} after 240s")
        time.sleep(2.0)


def _stream_messages(logs, group: str, stream: str) -> list[str]:
    """Every message in one log stream, or none while the stream does not exist yet."""
    try:
        req = {"logGroupName": group, "logStreamName": stream, "startFromHead": True}
        out: list[str] = []
        for _ in range(20):
            page = logs.get_log_events(**req)
            out += [e["message"] for e in page["events"]]
            if not page["events"]:
                return out
            req["nextToken"] = page["nextForwardToken"]
        return out
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch evaluation over the caller's log group finds the two sessions of the named service,
    ignores a session another service wrote there, and scores both sessions with each evaluator.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-start.html
    """
    agc = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")
    budget = min(float(_BUDGET_S), ctx.time_left() - 300)

    group = ctx.unique_name("/sim2real/agc-batch-sessions-")
    service = ctx.unique_name("sim2real-harbour-")
    bystander = ctx.unique_name("sim2real-bystander-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="spans")

    ours = [f"sim2real-{uuid.uuid4().hex}" for _ in range(2)]
    theirs = f"sim2real-{uuid.uuid4().hex}"
    now_ns = time.time_ns()
    spans = [_agent_span(service, ours[0], "tides", now_ns - 4_000_000_000),
             _agent_span(service, ours[1], "ferry", now_ns - 3_000_000_000),
             _agent_span(bystander, theirs, "museum", now_ns - 2_000_000_000)]
    since_s = int(time.time())
    logs.put_log_events(logGroupName=group, logStreamName="spans", logEvents=[
        {"timestamp": s["endTimeUnixNano"] // 1_000_000, "message": json.dumps(s)} for s in spans])
    _searchable(logs, group, since_s, min(300.0, budget / 4))

    name = ("sim2real_scores_" + uuid.uuid4().hex)[:48]
    started = agc.start_batch_evaluation(
        batchEvaluationName=name,
        evaluators=[{"evaluatorId": e} for e in _EVALUATORS],
        dataSourceConfig={"cloudWatchLogs": {"serviceNames": [service], "logGroupNames": [group]}},
        outputConfig={"cloudWatchConfig": {"resultDestination": "SOURCE_LOG_GROUP"}},
        clientToken=str(uuid.uuid4()) + "-sim2real",
        tags={"sim2real": CHECK},
    )
    job_id = started["batchEvaluationId"]
    ctx.on_cleanup(lambda jid=job_id: _drop_job(agc, jid))

    final = _wait(lambda: agc.get_batch_evaluation(batchEvaluationId=job_id),
                  lambda j: j["status"] in _FINISHED, budget, "the batch evaluation finishing")
    assert final["status"] == "COMPLETED", (
        f"the batch evaluation ended {final['status']!r}: {final.get('errorDetails')!r}"
    )
    tally = final["evaluationResults"]
    counts = {k: tally.get(k) for k in ("totalNumberOfSessions", "numberOfSessionsCompleted",
                                        "numberOfSessionsFailed", "numberOfSessionsIgnored")}
    assert counts == {"totalNumberOfSessions": 2, "numberOfSessionsCompleted": 2,
                      "numberOfSessionsFailed": 0, "numberOfSessionsIgnored": 0}, (
        f"two sessions of the named service and one of another gave session counts {counts!r}"
    )
    per_evaluator = {e["evaluatorId"]: (e["totalEvaluated"], e["totalFailed"])
                     for e in tally["evaluatorSummaries"]}
    assert per_evaluator == {e: (2, 0) for e in _EVALUATORS}, (
        f"evaluator summaries (evaluated, failed) were {per_evaluator!r}; each evaluator owes both sessions"
    )

    stream = final["outputConfig"]["cloudWatchConfig"]["logStreamName"]
    written = _wait(lambda: _stream_messages(logs, group, stream), lambda m: len(m) >= 4, 180,
                    "per-session results in the source log group")
    records = [json.loads(m) for m in written]
    pairs = sorted((r["attributes"]["session.id"], r["attributes"]["gen_ai.evaluation.name"]) for r in records)
    expected = sorted((sid, e) for sid in ours for e in _EVALUATORS)
    assert pairs == expected, (
        f"result events cover {len(pairs)} session/evaluator pairs; "
        f"own sessions hit {sum(p[0] in ours for p in pairs)}, other service {sum(p[0] == theirs for p in pairs)}; "
        f"expected one per own session and evaluator ({len(expected)})"
    )
    named = {r["resource"]["attributes"]["service.name"] for r in records}
    assert named == {service}, f"result events name services {sorted(named)!r}, not only the evaluated one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
