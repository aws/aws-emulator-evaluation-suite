"""batch-evaluation-time-range-start-excludes-earlier-sessions."""
from __future__ import annotations

import json
import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluation-time-range-start-excludes-earlier-sessions"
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
        "name": "invoke_agent TimetableHelper",
        "kind": "INTERNAL",
        "startTimeUnixNano": at_ns - 2_000_000_000,
        "endTimeUnixNano": at_ns,
        "status": {"code": "OK"},
        "attributes": {
            "session.id": session,
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "TimetableHelper",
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


def _named_sessions(logs, group: str, sessions: tuple) -> set:
    """Which of ``sessions`` the per-session result events written to ``group`` mention."""
    found = set()
    for page in logs.get_paginator("filter_log_events").paginate(logGroupName=group):
        for event in page["events"]:
            found.update(s for s in sessions if s in event["message"])
    return found


def _start(ctx, agc, label: str, source: dict, results_group: str) -> str:
    """Start one Helpfulness batch evaluation over ``source`` that writes its per-session results
    to ``results_group``, and register its delete."""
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
    """A batch evaluation whose filter sets timeRange.startTime evaluates only the session whose
    spans follow that time and writes no result for the earlier one; unfiltered, it covers both.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-start.html
    """
    agc = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")

    group = ctx.unique_name("/sim2real/agc-batch-window-")
    service = ctx.unique_name("sim2real-timetable-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="spans")

    now = datetime.now(timezone.utc)
    early_at = now - timedelta(hours=3)
    late_at = now - timedelta(minutes=2)
    early_session = f"sim2real-early-{uuid.uuid4().hex}"
    late_session = f"sim2real-late-{uuid.uuid4().hex}"
    events = [
        (early_at, early_session, "When does the first tram leave Central?", "The first tram leaves at 05:40."),
        (late_at, late_session, "Is the harbour ferry running on Sunday?", "Yes, it runs hourly from 09:00."),
    ]
    logs.put_log_events(logGroupName=group, logStreamName="spans", logEvents=[
        {"timestamp": int(at.timestamp() * 1000),
         "message": _turn(service, session, int(at.timestamp() * 1_000_000_000), question, answer)}
        for at, session, question, answer in events])
    _wait_for(lambda: _insights_rows(logs, group, int(early_at.timestamp()) - 600), lambda n: n == 2,
              300, "both sessions' spans to be queryable")

    outputs = {}
    for label in ("windowed", "unfiltered"):
        outputs[label] = ctx.unique_name(f"/sim2real/agc-window-results-{label}-")
        logs.create_log_group(logGroupName=outputs[label], tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(lambda g=outputs[label]: logs.delete_log_group(logGroupName=g),
                                 "ResourceNotFoundException"))

    cutoff = (now - timedelta(hours=1)).replace(microsecond=0)
    windowed = _start(ctx, agc, "window", {
        "serviceNames": [service], "logGroupNames": [group],
        "filterConfig": {"timeRange": {"startTime": cutoff}}}, outputs["windowed"])
    unfiltered = _start(ctx, agc, "all", {"serviceNames": [service], "logGroupNames": [group]},
                        outputs["unfiltered"])

    finished = {}
    for label, job_id in (("windowed", windowed), ("unfiltered", unfiltered)):
        finished[label] = _wait_for(lambda j=job_id: agc.get_batch_evaluation(batchEvaluationId=j),
                                    lambda r: r["status"] in _DONE, max(60.0, ctx.time_left() - 200),
                                    f"the {label} batch evaluation to finish")

    totals = {label: (job.get("evaluationResults") or {}).get("totalNumberOfSessions")
              for label, job in finished.items()}
    assert totals["unfiltered"] == 2, (
        f"the unfiltered evaluation counted {totals['unfiltered']!r} sessions, expected both; "
        f"it ended {finished['unfiltered']['status']!r} with {finished['unfiltered'].get('errorDetails')!r}")
    assert totals["windowed"] == 1, (
        f"with startTime between the two sessions the evaluation counted {totals['windowed']!r} "
        f"sessions, expected only the later one; it ended {finished['windowed']['status']!r}")

    both = (early_session, late_session)
    unfiltered_saw = _wait_for(lambda: _named_sessions(logs, outputs["unfiltered"], both),
                               lambda seen: seen == set(both), 180,
                               "the unfiltered evaluation's results for both sessions")
    windowed_saw = _wait_for(lambda: _named_sessions(logs, outputs["windowed"], both),
                             lambda seen: late_session in seen, 180,
                             "the windowed evaluation's result for the later session")
    assert unfiltered_saw == set(both), "the unfiltered evaluation did not write a result for each session"
    assert early_session not in windowed_saw, (
        "with startTime after the earlier session the evaluation still wrote a result for that session")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
