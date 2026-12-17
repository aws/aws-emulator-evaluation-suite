"""batch-evaluation-time-range-end-excludes-later-sessions."""
from __future__ import annotations

import json
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluation-time-range-end-excludes-later-sessions"
GROUP = "evaluation"
SERVICES = ["bedrock-agentcore"]

_BUDGET_S = 1500
_EVALUATOR = "Builtin.Helpfulness"
_DONE = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED")
_EARLIER = ("Which platform does the airport shuttle leave from?",
            "The airport shuttle leaves from platform four, beside the ticket hall.")
_LATER = ("Is there a cloakroom at the central library?",
          "Yes, the central library has a free cloakroom on the ground floor.")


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


def _poll(read, done, budget_s: float, what: str):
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


def _turn(service: str, session: str, turn: tuple[str, str], end: datetime) -> dict:
    """A single traced agent invocation that ended at ``end``."""
    end_ns = int(end.timestamp() * 1_000_000_000)
    return {
        "resource": {"attributes": {"service.name": service}},
        "scope": {"name": "strands.telemetry.tracer", "version": ""},
        "traceId": secrets.token_hex(16),
        "spanId": secrets.token_hex(8),
        "name": "invoke_agent CityHelper",
        "kind": "INTERNAL",
        "startTimeUnixNano": end_ns - 2_000_000_000,
        "endTimeUnixNano": end_ns,
        "durationNano": 2_000_000_000,
        "status": {"code": "OK"},
        "attributes": {
            "session.id": session,
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "CityHelper",
            "gen_ai.system": "strands-agents",
        },
        "events": [
            {"name": "gen_ai.user.message", "attributes": {"content": json.dumps([{"text": turn[0]}])}},
            {"name": "gen_ai.choice", "attributes": {"message": turn[1], "finish_reason": "end_turn"}},
        ],
    }


def _indexed(logs, group: str, start: datetime, budget_s: float) -> None:
    """Wait until Logs Insights returns both spans, the earlier one included."""

    def count():
        qid = logs.start_query(logGroupNames=[group], startTime=int(start.timestamp()) - 600,
                               endTime=int(time.time()) + 3600,
                               queryString="fields @message | limit 10")["queryId"]
        res = _poll(lambda: logs.get_query_results(queryId=qid),
                    lambda r: r["status"] in ("Complete", "Failed", "Cancelled", "Timeout"), 60,
                    "a Logs Insights query finishing")
        return len(res["results"]) if res["status"] == "Complete" else 0

    _poll(count, lambda n: n >= 2, budget_s, "both spans searchable in Logs Insights")


def _results_in(logs, group: str, stream: str) -> list[dict]:
    """The evaluation result records one job wrote to its stream, none before it exists."""
    req = {"logGroupName": group, "logStreamName": stream, "startFromHead": True}
    records: list[dict] = []
    try:
        for _ in range(20):
            page = logs.get_log_events(**req)
            records += [json.loads(e["message"]) for e in page["events"]]
            if not page["events"]:
                break
            req["nextToken"] = page["nextForwardToken"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    return records


def _remove_job(agc, job_id: str) -> None:
    """Delete the batch evaluation once it is finished, stopping it first if it still runs."""
    end = time.monotonic() + 240
    while True:
        try:
            state = agc.get_batch_evaluation(batchEvaluationId=job_id)["status"]
            if state in _DONE:
                agc.delete_batch_evaluation(batchEvaluationId=job_id)
                return
            if state != "STOPPING":
                agc.stop_batch_evaluation(batchEvaluationId=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError(f"batch evaluation still {state!r} after 240s")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch evaluation whose filter time range ends before a session was traced evaluates only the
    earlier session, while the same source over a range ending now evaluates both.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-start.html
    """
    agc = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")
    budget = min(float(_BUDGET_S), ctx.time_left() - 300)

    group = ctx.unique_name("/sim2real/agc-batch-window-")
    service = ctx.unique_name("sim2real-city-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="spans")

    # The range must end after the log group exists, so the later turn is stamped ahead of now.
    now = datetime.now(timezone.utc)
    earlier_at = now + timedelta(seconds=5)
    later_at = now + timedelta(minutes=30)
    early, late = (f"sim2real-{uuid.uuid4().hex}" for _ in range(2))
    spans = [_turn(service, early, _EARLIER, earlier_at), _turn(service, late, _LATER, later_at)]
    logs.put_log_events(logGroupName=group, logStreamName="spans", logEvents=[
        {"timestamp": s["endTimeUnixNano"] // 1_000_000, "message": json.dumps(s)} for s in spans])
    _indexed(logs, group, now, min(300.0, budget / 4))

    window_start = now - timedelta(minutes=5)
    cut = now + timedelta(minutes=10)
    until_after = now + timedelta(minutes=60)
    jobs = {}
    for label, end in (("cut", cut), ("open", until_after)):
        started = agc.start_batch_evaluation(
            batchEvaluationName=(f"sim2real_{label}_" + uuid.uuid4().hex)[:48],
            evaluators=[{"evaluatorId": _EVALUATOR}],
            dataSourceConfig={"cloudWatchLogs": {
                "serviceNames": [service], "logGroupNames": [group],
                "filterConfig": {"timeRange": {"startTime": window_start, "endTime": end}},
            }},
            outputConfig={"cloudWatchConfig": {"resultDestination": "SOURCE_LOG_GROUP"}},
            clientToken=str(uuid.uuid4()) + "-sim2real",
            tags={"sim2real": CHECK},
        )
        jobs[label] = started["batchEvaluationId"]
        ctx.on_cleanup(lambda jid=started["batchEvaluationId"]: _remove_job(agc, jid))

    final = {label: _poll(lambda jid=jid: agc.get_batch_evaluation(batchEvaluationId=jid),
                          lambda j: j["status"] in _DONE, budget / 2, f"the {label} batch evaluation finishing")
             for label, jid in jobs.items()}
    for label, job in final.items():
        assert job["status"] == "COMPLETED", (
            f"the {label} batch evaluation ended {job['status']!r}: {job.get('errorDetails')!r}"
        )

    sizes = {label: (job["evaluationResults"]["totalNumberOfSessions"],
                     job["evaluationResults"]["numberOfSessionsCompleted"]) for label, job in final.items()}
    assert sizes == {"cut": (1, 1), "open": (2, 2)}, (
        f"(sessions found, completed) per job were {sizes!r}; the range ending between the two "
        "turns owes only the earlier session"
    )

    scored = {}
    for label, job in final.items():
        stream = job["outputConfig"]["cloudWatchConfig"]["logStreamName"]
        want = sizes[label][0]
        records = _poll(lambda st=stream: _results_in(logs, group, st), lambda r: len(r) >= want, 180,
                        f"the {label} job's result records")
        scored[label] = sorted(r["attributes"]["session.id"] for r in records)
    assert scored == {"cut": [early], "open": sorted([early, late])}, (
        f"result records per job: cut scored {len(scored['cut'])} (earlier session among them: "
        f"{early in scored['cut']}), open scored {len(scored['open'])}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
