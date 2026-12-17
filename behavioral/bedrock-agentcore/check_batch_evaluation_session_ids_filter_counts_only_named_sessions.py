"""batch-evaluation-session-ids-filter-counts-only-named-sessions."""
from __future__ import annotations

import json
import secrets
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluation-session-ids-filter-counts-only-named-sessions"
GROUP = "batch-evaluation"
SERVICES = ["bedrock-agentcore"]

_DONE = {"COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, ready, budget_s: float, what: str):
    """Poll ``read()`` until ``ready`` accepts it; raise naming ``what`` when the budget runs out."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(2.0, pause * 1.5)


def _turn(service: str, session: str, at_ns: int, question: str, answer: str) -> str:
    """One finished invoke_agent span of ``service`` in ``session`` that ended at ``at_ns``."""
    return json.dumps({
        "resource": {"attributes": {"service.name": service}},
        "scope": {"name": "strands.telemetry.tracer", "version": ""},
        "traceId": secrets.token_hex(16),
        "spanId": secrets.token_hex(8),
        "name": "invoke_agent PantryPlanner",
        "kind": "INTERNAL",
        "startTimeUnixNano": at_ns - 2_000_000_000,
        "endTimeUnixNano": at_ns,
        "status": {"code": "OK"},
        "attributes": {
            "session.id": session,
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "PantryPlanner",
            "gen_ai.system": "strands-agents",
        },
        "events": [
            {"name": "gen_ai.user.message", "attributes": {"content": json.dumps([{"text": question}])}},
            {"name": "gen_ai.choice", "attributes": {"message": answer, "finish_reason": "end_turn"}},
        ],
    })


def _insights_rows(logs, group: str, start_s: int) -> int:
    """How many events a finished Logs Insights query over ``group`` returns."""
    query_id = logs.start_query(
        logGroupNames=[group], startTime=start_s, endTime=int(time.time()) + 600,
        queryString="fields @timestamp | limit 20")["queryId"]
    result = _wait_for(lambda: logs.get_query_results(queryId=query_id),
                       lambda r: r["status"] in ("Complete", "Failed", "Cancelled", "Timeout"),
                       90, "the Logs Insights query to finish")
    return len(result["results"]) if result["status"] == "Complete" else -1


def _remove_when_done(agc, job_id: str) -> None:
    """Delete the batch evaluation once it is terminal, then wait until it reads not-found."""
    _wait_for(lambda: agc.get_batch_evaluation(batchEvaluationId=job_id)["status"],
              lambda s: s in _DONE, 240, f"batch evaluation {job_id} to finish before its delete")
    agc.delete_batch_evaluation(batchEvaluationId=job_id)

    def gone() -> bool:
        try:
            agc.get_batch_evaluation(batchEvaluationId=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _wait_for(gone, bool, 120, f"batch evaluation {job_id} to be deleted")


def _sessions_in_results(logs, group: str, sessions: list) -> set:
    """Which of ``sessions`` some per-session result event in ``group`` names."""
    seen = set()
    for page in logs.get_paginator("filter_log_events").paginate(logGroupName=group):
        for event in page["events"]:
            seen.update(s for s in sessions if s in event["message"])
    return seen


def _start(ctx, agc, label: str, source: dict, results_group: str) -> str:
    """Start one Helpfulness batch evaluation over ``source``, writing per-session results to
    ``results_group``, and register its delete."""
    name = ("sim2real_" + label + "_" + uuid.uuid4().hex[:12])[:48]
    job_id = agc.start_batch_evaluation(
        batchEvaluationName=name, evaluators=[{"evaluatorId": "Builtin.Helpfulness"}],
        dataSourceConfig={"cloudWatchLogs": source}, clientToken=str(uuid.uuid4()),
        outputConfig={"cloudWatchConfig": {"resultDestination": "DEDICATED_LOG_GROUP",
                                           "logGroupName": results_group}},
        tags={"sim2real": CHECK})["batchEvaluationId"]
    ctx.on_cleanup(_teardown(lambda j=job_id: _remove_when_done(agc, j), "ResourceNotFoundException"))
    return job_id


@tags("axis:negative-delivery", "cap:c4", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A batch evaluation filtered by sessionIds counts and writes results for only the named
    sessions of its source, none for the third; the same source unfiltered covers all three.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-start.html
    """
    agc = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")

    group = ctx.unique_name("/sim2real/agc-batch-sessions-")
    service = ctx.unique_name("sim2real-pantry-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="spans")

    at_ns = time.time_ns() - 45_000_000_000
    turns = [
        ("What can I cook with lentils and carrots?", "A lentil and carrot soup takes about 40 minutes."),
        ("How long do eggs keep in the fridge?", "Fresh eggs keep for three to five weeks."),
        ("Can I freeze cooked rice?", "Yes, cool it quickly and freeze it for up to a month."),
    ]
    sessions = [f"sim2real-pantry-{uuid.uuid4().hex}" for _ in turns]
    logs.put_log_events(logGroupName=group, logStreamName="spans", logEvents=[
        {"timestamp": at_ns // 1_000_000, "message": _turn(service, session, at_ns, question, answer)}
        for session, (question, answer) in zip(sessions, turns)])
    _wait_for(lambda: _insights_rows(logs, group, at_ns // 1_000_000_000 - 600), lambda n: n == 3,
              300, "the three sessions' spans to be queryable")

    results = {}
    for label in ("filtered", "unfiltered"):
        results[label] = ctx.unique_name(f"/sim2real/agc-batch-results-{label}-")
        logs.create_log_group(logGroupName=results[label], tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(lambda g=results[label]: logs.delete_log_group(logGroupName=g),
                                 "ResourceNotFoundException"))

    named = [sessions[0], sessions[2]]
    left_out = sessions[1]
    filtered = _start(ctx, agc, "named", {
        "serviceNames": [service], "logGroupNames": [group], "filterConfig": {"sessionIds": named}},
        results["filtered"])
    unfiltered = _start(ctx, agc, "every", {"serviceNames": [service], "logGroupNames": [group]},
                        results["unfiltered"])

    finished = {}
    for label, job_id in (("filtered", filtered), ("unfiltered", unfiltered)):
        finished[label] = _wait_for(lambda j=job_id: agc.get_batch_evaluation(batchEvaluationId=j),
                                    lambda r: r["status"] in _DONE, max(60.0, ctx.time_left() - 200),
                                    f"the {label} batch evaluation to finish")
        assert finished[label]["status"] == "COMPLETED", (
            f"the {label} evaluation ended {finished[label]['status']!r} "
            f"with {finished[label].get('errorDetails')!r}")

    counted = {label: job["evaluationResults"]["totalNumberOfSessions"] for label, job in finished.items()}
    assert counted["unfiltered"] == 3, f"the unfiltered evaluation counted {counted['unfiltered']!r} of 3 sessions"
    assert counted["filtered"] == 2, (
        f"filtered to two session ids the evaluation counted {counted['filtered']!r} sessions")

    written = {}
    for label, expected in (("unfiltered", set(sessions)), ("filtered", set(named))):
        written[label] = _wait_for(lambda g=results[label]: _sessions_in_results(logs, g, sessions),
                                   lambda seen, want=expected: want <= seen, 180,
                                   f"the {label} evaluation's per-session results for every session it kept")
    assert written["unfiltered"] == set(sessions), (
        f"the unfiltered evaluation wrote results naming {len(written['unfiltered'])} of the 3 sessions")
    assert left_out not in written["filtered"], (
        "the evaluation filtered to two session ids wrote a result for the session it did not name")
    assert written["filtered"] == set(named), (
        f"the filtered evaluation wrote results naming {len(written['filtered'])} sessions, expected the 2 named")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
