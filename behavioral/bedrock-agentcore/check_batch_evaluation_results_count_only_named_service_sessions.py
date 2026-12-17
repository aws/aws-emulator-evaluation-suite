"""batch-evaluation-results-count-only-named-service-sessions."""
from __future__ import annotations

import json
import secrets
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluation-results-count-only-named-service-sessions"
GROUP = "server-side"
SERVICES = ["bedrock-agentcore"]

_JUDGE = "Builtin.Helpfulness"
_FINISHED = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED")
_TURNS = (
    ("What time does the museum open on Sundays?", "On Sundays the museum opens at ten in the morning."),
    ("Is there a fee to borrow a library card?", "No, a library card is free for every resident."),
)
_STRAY = ("Can I bring my dog on the ferry?", "Dogs on a leash may ride on the ferry's outer deck.")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on any failure but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, budget_s: float, what: str):
    """Call ``read()`` until ``done`` accepts the value; raise naming ``what`` past the budget."""
    stop = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(2.0, pause * 1.5)


def _span(service: str, session: str, question: str, answer: str) -> str:
    """A finished OpenTelemetry invoke_agent span for one session turn of ``service``."""
    end = time.time_ns()
    return json.dumps({
        "resource": {"attributes": {"service.name": service}},
        "scope": {"name": "strands.telemetry.tracer", "version": ""},
        "traceId": secrets.token_hex(16),
        "spanId": secrets.token_hex(8),
        "name": "invoke_agent CityHelper",
        "kind": "INTERNAL",
        "startTimeUnixNano": end - 2_000_000_000,
        "endTimeUnixNano": end,
        "status": {"code": "OK"},
        "attributes": {
            "session.id": session,
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "CityHelper",
            "gen_ai.system": "strands-agents",
        },
        "events": [
            {"name": "gen_ai.user.message", "attributes": {"content": json.dumps([{"text": question}])}},
            {"name": "gen_ai.choice", "attributes": {"message": answer, "finish_reason": "end_turn"}},
        ],
    })


def _indexed_rows(logs, group: str, since_s: int, budget_s: float) -> int:
    """How many span rows a Logs Insights query over ``group`` sees once the query finishes."""
    query_id = logs.start_query(
        logGroupNames=[group], startTime=since_s - 300, endTime=int(time.time()) + 300,
        queryString="fields @message | filter @message like /invoke_agent/ | limit 20",
    )["queryId"]
    result = _wait_for(lambda: logs.get_query_results(queryId=query_id),
                       lambda r: r["status"] in ("Complete", "Failed", "Cancelled", "Timeout"),
                       budget_s, "the Logs Insights query to finish")
    return len(result["results"]) if result["status"] == "Complete" else -1


def _result_events(logs, group: str, stream: str) -> list:
    """Every evaluation-result event the job wrote to ``stream``, paging forward to the end."""
    out, token = [], None
    while True:
        args = {"logGroupName": group, "logStreamName": stream, "startFromHead": True}
        if token:
            args["nextToken"] = token
        page = logs.get_log_events(**args)
        for event in page["events"]:
            body = json.loads(event["message"])
            if body.get("name") == "gen_ai.evaluation.result":
                out.append(body["attributes"])
        if page.get("nextForwardToken") in (None, token):
            return out
        token = page["nextForwardToken"]


def _delete_job(agc, job_id: str, budget_s: float = 300.0) -> None:
    """Delete the batch evaluation once it is finished, then wait until it reads as gone."""
    def status():
        try:
            return agc.get_batch_evaluation(batchEvaluationId=job_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return None
            raise

    if _wait_for(status, lambda s: s is None or s in _FINISHED, budget_s, "the job to finish") is None:
        return
    _teardown(lambda: agc.delete_batch_evaluation(batchEvaluationId=job_id), "ResourceNotFoundException")()
    _wait_for(status, lambda s: s is None, budget_s, "the deleted job to read as gone")


@tags("axis:happy-path", "cap:c4", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A batch evaluation over two sessions of the named service and one of another counts and
    scores exactly the two, and its one evaluator summary's averageScore is the mean of the
    per-session scores it writes to the job's own result stream."""
    agc = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")
    room = max(300.0, ctx.time_left() - 120)

    group = ctx.unique_name("/sim2real/behav-agc-batch-counts-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="spans")

    named = ctx.unique_name("sim2real-city-")
    stray = ctx.unique_name("sim2real-ferry-")
    since = int(time.time())
    stamp = int(time.time() * 1000)
    sessions = [f"sim2real-{uuid.uuid4().hex}" for _ in _TURNS]
    events = [_span(named, sid, q, a) for sid, (q, a) in zip(sessions, _TURNS)]
    events.append(_span(stray, f"sim2real-{uuid.uuid4().hex}", *_STRAY))
    logs.put_log_events(
        logGroupName=group, logStreamName="spans",
        logEvents=[{"timestamp": stamp, "message": m} for m in events],
    )
    # The job discovers sessions by querying the group, so all three spans are indexed first.
    _wait_for(lambda: _indexed_rows(logs, group, since, 60.0), lambda n: n == len(events),
              min(300.0, room / 4), "every written span to be queryable")

    started = agc.start_batch_evaluation(
        batchEvaluationName=ctx.unique_name("sim2real_counts_").replace("-", "_")[:48],
        evaluators=[{"evaluatorId": _JUDGE}],
        dataSourceConfig={"cloudWatchLogs": {"serviceNames": [named], "logGroupNames": [group]}},
        outputConfig={"cloudWatchConfig": {"resultDestination": "SOURCE_LOG_GROUP"}},
        clientToken=str(uuid.uuid4()),
        tags={"sim2real": CHECK},
    )
    job_id = started["batchEvaluationId"]
    ctx.on_cleanup(lambda jid=job_id: _delete_job(agc, jid))

    final = _wait_for(lambda: agc.get_batch_evaluation(batchEvaluationId=job_id),
                      lambda j: j["status"] in _FINISHED, room * 0.6, "the batch evaluation to finish")
    assert final["status"] == "COMPLETED", (
        f"the batch evaluation ended {final['status']!r} with errors {final.get('errorDetails')!r}"
    )
    results = final["evaluationResults"]
    assert results["totalNumberOfSessions"] == len(_TURNS), (
        f"totalNumberOfSessions is {results['totalNumberOfSessions']!r}; the named service wrote "
        f"{len(_TURNS)} sessions and the other service's session is not the job's"
    )
    tally = {k: results.get(k) for k in ("numberOfSessionsCompleted", "numberOfSessionsFailed",
                                         "numberOfSessionsIgnored", "numberOfSessionsInProgress")}
    assert tally["numberOfSessionsCompleted"] == len(_TURNS), (
        f"a COMPLETED job over {len(_TURNS)} sessions reported per-state counts {tally!r}"
    )
    assert sum(v or 0 for v in tally.values()) == results["totalNumberOfSessions"], (
        f"the per-state counts {tally!r} do not add up to {results['totalNumberOfSessions']!r}"
    )

    summaries = results["evaluatorSummaries"]
    assert [s["evaluatorId"] for s in summaries] == [_JUDGE], (
        f"one evaluator ran, yet the summaries name {[s.get('evaluatorId') for s in summaries]!r}"
    )
    average = summaries[0]["statistics"]["averageScore"]
    assert isinstance(average, (int, float)) and 0.0 <= average <= 1.0, (
        f"the {_JUDGE} average score is {average!r}, outside the judge's 0 to 1 range"
    )

    assert (summaries[0].get("totalEvaluated"), summaries[0].get("totalFailed")) == (len(_TURNS), 0), (
        f"the {_JUDGE} summary evaluated {summaries[0].get('totalEvaluated')!r} and failed "
        f"{summaries[0].get('totalFailed')!r}, expected {len(_TURNS)} and 0"
    )

    # The per-session scores land in the job's own stream of the source group.
    stream = final["outputConfig"]["cloudWatchConfig"]["logStreamName"]
    scored = _wait_for(lambda: _result_events(logs, group, stream), lambda r: len(r) >= len(_TURNS),
                       min(120.0, room / 4), "a result event for every evaluated session")
    assert sorted(r["session.id"] for r in scored) == sorted(sessions), (
        f"the result events name {len(scored)} session(s), not exactly the {len(_TURNS)} written "
        f"for the named service"
    )
    assert {r["gen_ai.evaluation.name"] for r in scored} == {_JUDGE}, (
        f"the result events name evaluators {sorted({r['gen_ai.evaluation.name'] for r in scored})!r}"
    )
    mean = sum(r["gen_ai.evaluation.score.value"] for r in scored) / len(scored)
    assert abs(average - mean) <= 0.005, (
        f"averageScore {average!r} is not the mean {mean!r} of the per-session scores written"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
