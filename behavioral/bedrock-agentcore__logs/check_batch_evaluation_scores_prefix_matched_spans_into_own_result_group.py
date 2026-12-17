"""batch-evaluation-scores-prefix-matched-spans-into-own-result-group."""
from __future__ import annotations

import json
import secrets
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluation-scores-prefix-matched-spans-into-own-result-group"
GROUP = "data-plane"
SERVICES = ["bedrock-agentcore", "logs"]

_EVALUATOR = "Builtin.Helpfulness"
_DONE = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED")
_QUESTION = "Which of the two ferry crossings leaves first tomorrow morning?"
_ANSWER = "The north crossing leaves first, at 06:40; the south crossing follows at 07:15."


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
    """Read until ``ready(value)``; raise naming the last value once ``budget_s`` is spent."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if ready(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 2.0)


def _agent_span(service: str, session: str, trace: str) -> dict:
    """One finished agent turn, prompt and reply carried on the span itself."""
    end = time.time_ns()
    return {
        "resource": {"attributes": {"service.name": service}},
        "scope": {"name": "strands.telemetry.tracer", "version": ""},
        "traceId": trace,
        "spanId": secrets.token_hex(8),
        "name": "invoke_agent FerryDesk",
        "kind": "INTERNAL",
        "startTimeUnixNano": end - 1_500_000_000,
        "endTimeUnixNano": end,
        "durationNano": 1_500_000_000,
        "status": {"code": "OK"},
        "attributes": {
            "session.id": session,
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "FerryDesk",
            "gen_ai.system": "strands-agents",
        },
        "events": [
            {"name": "gen_ai.user.message", "attributes": {"content": json.dumps([{"text": _QUESTION}])}},
            {"name": "gen_ai.choice", "attributes": {"message": _ANSWER, "finish_reason": "end_turn"}},
        ],
    }


def _queryable(logs, group: str, since_s: int, budget_s: float) -> None:
    """Block until a Logs Insights query over ``group`` returns the written span."""

    def rows():
        try:
            qid = logs.start_query(logGroupNames=[group], startTime=since_s - 600,
                                   endTime=int(time.time()) + 600,
                                   queryString="fields @message | limit 2")["queryId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
            return []
        res = _wait(lambda: logs.get_query_results(queryId=qid),
                    lambda r: r["status"] in ("Complete", "Failed", "Cancelled", "Timeout"),
                    60.0, "the Insights query finishing")
        return res["results"] if res["status"] == "Complete" else []

    _wait(rows, bool, budget_s, "the span in Logs Insights")


def _events(logs, group: str, stream: str) -> list[dict]:
    """Every result record in ``stream``, decoded."""
    out, token = [], None
    while True:
        kw = {"logGroupName": group, "logStreamName": stream, "startFromHead": True}
        if token:
            kw["nextToken"] = token
        try:
            page = logs.get_log_events(**kw)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return []
            raise
        out.extend(json.loads(e["message"]) for e in page["events"])
        if page["nextForwardToken"] == token:
            return out
        token = page["nextForwardToken"]


def _delete_job(agc, job_id: str, budget_s: float = 40.0) -> None:
    """Delete the job once it reaches a terminal status."""
    try:
        _wait(lambda: agc.get_batch_evaluation(batchEvaluationId=job_id)["status"],
              lambda s: s in _DONE, budget_s, "the batch evaluation becoming terminal")
        agc.delete_batch_evaluation(batchEvaluationId=job_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch evaluation finds the caller's spans through a log group name prefix, scores the one
    session they form, and writes one result event per turn, naming the evaluator and the span's
    trace, into the dedicated result log group the caller named."""
    agc = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")
    budget = max(240.0, ctx.time_left() - 120)

    prefix = ctx.unique_name("/sim2real-xsvc/agc-spans-")
    source = f"{prefix}/agent"
    results = ctx.unique_name("/sim2real-xsvc/agc-scores-")
    service = ctx.unique_name("sim2real-ferrydesk-")
    session = f"sim2real-{uuid.uuid4().hex}"
    trace = secrets.token_hex(16)

    for group in (source, results):
        logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                                 "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=source, logStreamName="spans")
    since = int(time.time())
    logs.put_log_events(logGroupName=source, logStreamName="spans", logEvents=[
        {"timestamp": int(time.time() * 1000), "message": json.dumps(_agent_span(service, session, trace))},
    ])
    _queryable(logs, source, since, min(300.0, budget / 3))

    name = ctx.unique_name("sim2real_scores_").replace("-", "_")[:48]
    started = agc.start_batch_evaluation(
        batchEvaluationName=name,
        evaluators=[{"evaluatorId": _EVALUATOR}],
        dataSourceConfig={"cloudWatchLogs": {
            "serviceNames": [service],
            "logGroupNamePrefixes": [prefix],
            "filterConfig": {"sessionIds": [session]},
        }},
        outputConfig={"cloudWatchConfig": {"resultDestination": "DEDICATED_LOG_GROUP", "logGroupName": results}},
        clientToken=uuid.uuid4().hex + uuid.uuid4().hex[:8],
        tags={"sim2real": CHECK},
    )
    job = started["batchEvaluationId"]
    ctx.on_cleanup(lambda j=job: _delete_job(agc, j))

    final = _wait(lambda: agc.get_batch_evaluation(batchEvaluationId=job),
                  lambda j: j["status"] in _DONE, budget / 2, "the batch evaluation finishing")
    assert final["status"] == "COMPLETED", (
        f"the job ended {final['status']!r} with errors {final.get('errorDetails')!r}, not COMPLETED"
    )
    summary = final["evaluationResults"]
    counts = (summary["totalNumberOfSessions"], summary["numberOfSessionsCompleted"],
              summary["numberOfSessionsFailed"])
    assert counts == (1, 1, 0), f"(total, completed, failed) sessions were {counts!r}, not (1, 1, 0)"
    out = final["outputConfig"]["cloudWatchConfig"]
    assert (out["logGroupName"], out["resultDestination"]) == (results, "DEDICATED_LOG_GROUP"), (
        f"the job reports its results going to {out['resultDestination']!r} "
        f"{'the named group' if out['logGroupName'] == results else 'another group'}"
    )

    records = _wait(lambda: _events(logs, results, out["logStreamName"]), bool, 120.0,
                    "a result event in the named result group")
    assert len(records) == 1, f"one turn and one evaluator wrote {len(records)} result events, not 1"
    record = records[0]
    attrs = record["attributes"]
    assert record["name"] == "gen_ai.evaluation.result", f"the result event is named {record['name']!r}"
    assert attrs["gen_ai.evaluation.name"] == _EVALUATOR, (
        f"the event names evaluator {attrs['gen_ai.evaluation.name']!r}, not {_EVALUATOR!r}"
    )
    assert (attrs["session.id"], record["traceId"], attrs["gen_ai.response.id"]) == (session, trace, trace), (
        "the event does not carry the written span's session and trace: "
        f"session match {attrs['session.id'] == session}, traceId match {record['traceId'] == trace}, "
        f"response id match {attrs['gen_ai.response.id'] == trace}"
    )
    assert record["resource"]["attributes"]["service.name"] == service, (
        "the event's resource names a service other than the one the spans were written under"
    )
    score = attrs["gen_ai.evaluation.score.value"]
    assert isinstance(score, (int, float)) and 0 <= score <= 1, f"score value {score!r} is not in [0, 1]"
    assert isinstance(attrs["gen_ai.evaluation.score.label"], str) and attrs["gen_ai.evaluation.score.label"], (
        f"score label {attrs.get('gen_ai.evaluation.score.label')!r} is empty"
    )
    assert attrs["gen_ai.evaluation.explanation"].strip(), "the result event carries an empty explanation"
    assert attrs["aws.bedrock_agentcore.evaluation_job.arn"] == final["batchEvaluationArn"], (
        "the event names a different evaluation job than the one started"
    )
    evaluated = summary["evaluatorSummaries"]
    assert [(e["evaluatorId"], e["totalEvaluated"], e["statistics"]["averageScore"]) for e in evaluated] == [
        (_EVALUATOR, 1, score)
    ], f"the job summary {evaluated!r} does not average the single event score {score!r}"

    streams = logs.describe_log_streams(logGroupName=source)["logStreams"]
    assert [s["logStreamName"] for s in streams] == ["spans"], (
        f"the trace source group holds streams {[s['logStreamName'] for s in streams]!r}, "
        "not only the one the spans were written to"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
