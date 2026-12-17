"""batch-evaluation-names-and-prefixes-together-rejected."""
from __future__ import annotations

import json
import secrets
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluation-names-and-prefixes-together-rejected"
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
        "name": "invoke_agent WeatherDesk",
        "kind": "INTERNAL",
        "startTimeUnixNano": at_ns - 2_000_000_000,
        "endTimeUnixNano": at_ns,
        "status": {"code": "OK"},
        "attributes": {
            "session.id": session,
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "WeatherDesk",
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


def _refusal(call) -> tuple:
    """(code, message) of a refused call; an accepted one raises, naming what came back."""
    try:
        accepted = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the start was accepted: {accepted!r}")


def _named_jobs(agc, names: set) -> set:
    """Which of ``names`` ListBatchEvaluations shows, read through every page."""
    seen, token = set(), None
    while True:
        page = agc.list_batch_evaluations(**({"nextToken": token} if token else {}))
        seen.update(item["batchEvaluationName"] for item in page.get("batchEvaluations", [])
                    if item["batchEvaluationName"] in names)
        token = page.get("nextToken")
        if not token:
            return seen


def _start(ctx, agc, name: str, source: dict) -> str:
    """Start one Helpfulness batch evaluation named ``name`` over ``source``; register its delete."""
    job_id = agc.start_batch_evaluation(
        batchEvaluationName=name, evaluators=[{"evaluatorId": "Builtin.Helpfulness"}],
        dataSourceConfig={"cloudWatchLogs": source}, clientToken=str(uuid.uuid4()),
        tags={"sim2real": CHECK})["batchEvaluationId"]
    ctx.on_cleanup(_teardown(lambda j=job_id: _remove_when_done(agc, j), "ResourceNotFoundException"))
    return job_id


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A batch evaluation source naming both logGroupNames and logGroupNamePrefixes is refused and
    starts no job; the same source with the prefix alone starts and evaluates the group's session.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-start.html
    """
    agc = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")

    group = ctx.unique_name("/sim2real/agc-batch-selector-")
    service = ctx.unique_name("sim2real-weather-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=group, logStreamName="spans")
    at_ns = time.time_ns() - 30_000_000_000
    logs.put_log_events(logGroupName=group, logStreamName="spans", logEvents=[{
        "timestamp": at_ns // 1_000_000,
        "message": _turn(service, f"sim2real-forecast-{uuid.uuid4().hex}", at_ns,
                         "Will it rain in the valley tomorrow?", "Light rain is expected after 15:00.")}])
    _wait_for(lambda: _insights_rows(logs, group, at_ns // 1_000_000_000 - 600), lambda n: n == 1,
              300, "the session's span to be queryable")

    refused_name = ("sim2real_both_" + uuid.uuid4().hex[:12])
    got = _refusal(lambda: _start(ctx, agc, refused_name, {
        "serviceNames": [service], "logGroupNames": [group], "logGroupNamePrefixes": [group]}))
    assert got == ("ValidationException", "cloudWatchLogs must have exactly one of logGroupNames or "
                                          "logGroupNamePrefixes, not both"), (
        f"naming both selectors was answered {got!r}")

    kept_name = ("sim2real_prefix_" + uuid.uuid4().hex[:12])
    job_id = _start(ctx, agc, kept_name, {"serviceNames": [service], "logGroupNamePrefixes": [group]})
    listed = _wait_for(lambda: _named_jobs(agc, {refused_name, kept_name}), lambda s: kept_name in s,
                       60, "the accepted batch evaluation to list")
    assert listed == {kept_name}, f"ListBatchEvaluations shows {sorted(listed)!r}; the refused start left a job"

    job = _wait_for(lambda: agc.get_batch_evaluation(batchEvaluationId=job_id),
                    lambda r: r["status"] in _DONE, max(60.0, ctx.time_left() - 200),
                    "the prefix-selected batch evaluation to finish")
    assert job["status"] == "COMPLETED", f"the prefix-selected evaluation ended {job['status']!r}"
    total = job["evaluationResults"]["totalNumberOfSessions"]
    assert total == 1, f"the prefix-selected evaluation counted {total!r} sessions, expected the group's one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
