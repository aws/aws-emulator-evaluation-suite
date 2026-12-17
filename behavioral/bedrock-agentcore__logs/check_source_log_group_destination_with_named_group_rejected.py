"""source-log-group-destination-with-named-group-rejected."""
from __future__ import annotations

import json
import secrets
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "source-log-group-destination-with-named-group-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore", "logs"]

_ENDED = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED")
_NAMED = (
    "ValidationException",
    "logGroupName must not be specified when resultDestination is SOURCE_LOG_GROUP; "
    "results are written to each session's source log group.",
)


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


def _until(read, ok, budget_s: float, what: str):
    """Repeat ``read()`` until ``ok`` holds for it; raise with the last value on timeout."""
    deadline = time.monotonic() + budget_s
    nap = 1.0
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not within {budget_s:.0f}s, last {value!r}")
        time.sleep(nap)
        nap = min(2.0, nap * 2)


def _drop_job(agc, job_id: str) -> None:
    """Delete a batch evaluation once it has ended."""
    try:
        _until(lambda: agc.get_batch_evaluation(batchEvaluationId=job_id)["status"],
               lambda s: s in _ENDED, 40.0, "job end before delete")
        agc.delete_batch_evaluation(batchEvaluationId=job_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _turn(service: str, session: str, trace: str) -> dict:
    """A completed agent turn as a single span with its user message and choice."""
    stop = time.time_ns()
    return {
        "resource": {"attributes": {"service.name": service}},
        "scope": {"name": "strands.telemetry.tracer", "version": ""},
        "traceId": trace,
        "spanId": secrets.token_hex(8),
        "name": "invoke_agent LibraryDesk",
        "kind": "INTERNAL",
        "startTimeUnixNano": stop - 900_000_000,
        "endTimeUnixNano": stop,
        "durationNano": 900_000_000,
        "status": {"code": "OK"},
        "attributes": {"session.id": session, "gen_ai.operation.name": "invoke_agent",
                       "gen_ai.agent.name": "LibraryDesk", "gen_ai.system": "strands-agents"},
        "events": [
            {"name": "gen_ai.user.message",
             "attributes": {"content": json.dumps([{"text": "Is the reading room open on Sunday?"}])}},
            {"name": "gen_ai.choice",
             "attributes": {"message": "Yes, the reading room opens on Sunday from 10:00 to 16:00.",
                            "finish_reason": "end_turn"}},
        ],
    }


def _insights_has_rows(logs, group: str, since_s: int) -> bool:
    """True once Logs Insights returns any record of ``group``."""
    try:
        qid = logs.start_query(logGroupNames=[group], startTime=since_s - 600, endTime=int(time.time()) + 600,
                               queryString="fields @message | limit 1")["queryId"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return False
        raise
    res = _until(lambda: logs.get_query_results(queryId=qid),
                 lambda r: r["status"] in ("Complete", "Failed", "Cancelled", "Timeout"), 60.0, "query end")
    return res["status"] == "Complete" and bool(res["results"])


def _records(logs, group: str, stream: str) -> list[dict]:
    """Decoded events of one stream, oldest first."""
    try:
        page = logs.get_log_events(logGroupName=group, logStreamName=stream, startFromHead=True, limit=50)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return []
        raise
    return [json.loads(e["message"]) for e in page["events"]]


@tags("axis:rejection", "cap:c2", "cap:c4", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Naming a result group while asking for results in the source log group is refused; without
    the name, the job writes its result event back into the group the spans were read from."""
    agc = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")
    budget = max(240.0, ctx.time_left() - 120)

    spans = ctx.unique_name("/sim2real-xsvc/agc-trace-")
    named = ctx.unique_name("/sim2real-xsvc/agc-named-")
    logs.create_log_group(logGroupName=spans, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=spans), "ResourceNotFoundException"))
    # Deleted only if the refused request wrongly made it.
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=named), "ResourceNotFoundException"))

    service = ctx.unique_name("sim2real-library-")
    session = f"sim2real-{uuid.uuid4().hex}"
    trace = secrets.token_hex(16)
    logs.create_log_stream(logGroupName=spans, logStreamName="otel")
    since = int(time.time())
    logs.put_log_events(logGroupName=spans, logStreamName="otel", logEvents=[
        {"timestamp": int(time.time() * 1000), "message": json.dumps(_turn(service, session, trace))}])

    request = {
        "evaluators": [{"evaluatorId": "Builtin.Helpfulness"}],
        "dataSourceConfig": {"cloudWatchLogs": {"serviceNames": [service], "logGroupNames": [spans],
                                                "filterConfig": {"sessionIds": [session]}}},
        "tags": {"sim2real": CHECK},
    }
    title = ctx.unique_name("sim2real_back_").replace("-", "_")[:44]
    try:
        bad = agc.start_batch_evaluation(
            batchEvaluationName=f"{title}_nm", clientToken=uuid.uuid4().hex + "named0",
            outputConfig={"cloudWatchConfig": {"resultDestination": "SOURCE_LOG_GROUP", "logGroupName": named}},
            **request)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(lambda j=bad["batchEvaluationId"]: _drop_job(agc, j))
        raise AssertionError(f"a named group with SOURCE_LOG_GROUP was accepted, job {bad['status']!r}")
    assert got == _NAMED, f"the named group with SOURCE_LOG_GROUP answered {got!r}, not {_NAMED!r}"

    _until(lambda: _insights_has_rows(logs, spans, since), bool, min(300.0, budget / 3), "span indexed")
    ok = agc.start_batch_evaluation(
        batchEvaluationName=f"{title}_src", clientToken=uuid.uuid4().hex + "source",
        outputConfig={"cloudWatchConfig": {"resultDestination": "SOURCE_LOG_GROUP"}}, **request)
    job_id = ok["batchEvaluationId"]
    ctx.on_cleanup(lambda: _drop_job(agc, job_id))
    done = _until(lambda: agc.get_batch_evaluation(batchEvaluationId=job_id),
                  lambda j: j["status"] in _ENDED, budget / 2, "the control job ending")
    assert done["status"] == "COMPLETED", f"the control job ended {done['status']!r}: {done.get('errorDetails')!r}"
    dest = done["outputConfig"]["cloudWatchConfig"]
    assert dest["resultDestination"] == "SOURCE_LOG_GROUP", f"destination read back {dest['resultDestination']!r}"

    written = _until(
        lambda: [s["logStreamName"] for s in logs.describe_log_streams(logGroupName=spans)["logStreams"]
                 if s["logStreamName"] != "otel"],
        bool, 120.0, "a result stream in the source group")
    assert len(written) == 1, f"the source group gained {len(written)} result streams beside the span stream"
    events = _until(lambda: _records(logs, spans, written[0]), bool, 120.0, "result event in the source group")
    assert [(e["name"], e["attributes"]["session.id"], e["traceId"]) for e in events] == [
        ("gen_ai.evaluation.result", session, trace)
    ], f"the source group's result stream holds {len(events)} events, not one result for the written turn"
    assert logs.describe_log_groups(logGroupNamePrefix=named)["logGroups"] == [], (
        "the refused request created the group it named"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
