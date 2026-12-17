"""batch-evaluation-result-log-group-in-reserved-namespace-rejected."""
from __future__ import annotations

import json
import re
import secrets
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluation-result-log-group-in-reserved-namespace-rejected"
GROUP = "result-destination"
SERVICES = ["bedrock-agentcore", "logs"]

_EVALUATOR = "Builtin.TrajectoryExactOrderMatch"
_TOOLS = ["check_stock", "reserve_item"]
_RESERVED = "/aws/bedrock-agentcore/evaluations/"
_DEFAULT_GROUP = "/aws/bedrock-agentcore/evaluations/batch-evaluations/results/default"
_DONE = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED")
_SCOPE = {"name": "opentelemetry.instrumentation.shop_desk", "version": "1.0"}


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
        "name": "invoke_agent ShopDesk", "kind": "INTERNAL", "status": {"code": "OK"},
        "startTimeUnixNano": finished - 5_000_000_000, "endTimeUnixNano": finished,
        "attributes": {
            "session.id": session, "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "ShopDesk", "gen_ai.task.input": request,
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
                "gen_ai.tool.call.arguments": json.dumps({"item": step + 300}),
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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, starting batch evaluation {accepted!r}")


def _job_names(agc) -> set[str]:
    """Names of every batch evaluation the account lists."""
    names, token = set(), None
    while True:
        page = agc.list_batch_evaluations(maxResults=100, **({"nextToken": token} if token else {}))
        names.update(job["batchEvaluationName"] for job in page["batchEvaluations"])
        token = page.get("nextToken")
        if not token:
            return names


def _groups_named(logs, name: str) -> list[str]:
    """Log groups whose name is exactly ``name``."""
    found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
    return [g["logGroupName"] for g in found if g["logGroupName"] == name]


def _reap_log_group_if_made(logs, name: str) -> None:
    """Delete ``name`` should a faulty target have created it for the refused request."""
    if _groups_named(logs, name):
        logs.delete_log_group(logGroupName=name)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartBatchEvaluation refuses a result log group under the service-reserved evaluations
    namespace with ValidationException and creates neither the job nor the group, while the same
    request naming the caller's own group starts a job whose result lands in that group.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-start.html
    """
    agc = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")

    source = ctx.unique_name("/sim2real/xsvc-agc-reserved-src-")
    own = ctx.unique_name("/sim2real/xsvc-agc-reserved-out-")
    for group in (source, own):
        logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                                 "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=source, logStreamName="agent-spans")

    service = ctx.unique_name("sim2real-shop-desk-")
    session = f"sim2real-{uuid.uuid4().hex}"
    since = int(time.time())
    lines = _session_spans(service, session, "Hold item 300 for pickup.", "Item 300 is held for pickup.")
    stamp = int(time.time() * 1000)
    logs.put_log_events(logGroupName=source, logStreamName="agent-spans",
                        logEvents=[{"timestamp": stamp, "message": line} for line in lines])
    _wait_for(lambda: _searchable_rows(logs, source, since), lambda n: n == len(lines),
              240, f"all {len(lines)} span events to become searchable")

    def request(name: str, results_group: str) -> dict:
        return {
            "batchEvaluationName": name,
            "evaluators": [{"evaluatorId": _EVALUATOR}],
            "dataSourceConfig": {"cloudWatchLogs": {
                "serviceNames": [service], "logGroupNames": [source],
                "filterConfig": {"sessionIds": [session]},
            }},
            "evaluationMetadata": {"sessionMetadata": [{
                "sessionId": session,
                "groundTruth": {"inline": {"expectedTrajectory": {"toolNames": list(_TOOLS)}}},
            }]},
            "outputConfig": {"cloudWatchConfig": {"logGroupName": results_group}},
            "clientToken": str(uuid.uuid4()),
        }

    reserved = _RESERVED + ctx.unique_name("sim2real-results-")
    refused_name = "Sim2RealReserved" + uuid.uuid4().hex[:12]
    ctx.on_cleanup(_teardown(lambda: _reap_log_group_if_made(logs, reserved), "ResourceNotFoundException"))
    code, message = _refusal(lambda: agc.start_batch_evaluation(**request(refused_name, reserved)))
    assert (code, message) == ("ValidationException", (
        f"logGroupName must not be under the service-reserved namespace '{_RESERVED}' "
        f"(except the default group '{_DEFAULT_GROUP}')."
    )), f"a result log group under {_RESERVED!r} was refused with {code!r}: {message!r}"
    assert refused_name not in _job_names(agc), "the refused request still left a batch evaluation behind"
    assert _groups_named(logs, reserved) == [], "the refused request still created its result log group"

    control_name = "Sim2RealOwnGroup" + uuid.uuid4().hex[:12]
    started = agc.start_batch_evaluation(**request(control_name, own))
    job_id = started["batchEvaluationId"]
    ctx.on_cleanup(_teardown(lambda: _retire_job(agc, job_id), "ResourceNotFoundException"))
    assert re.fullmatch(re.escape(control_name) + r"-[a-zA-Z0-9]{10}", job_id), (
        f"StartBatchEvaluation returned a {len(job_id)}-character batchEvaluationId that is not "
        f"the job name followed by '-' and 10 alphanumerics"
    )
    finished = _wait_for(lambda: agc.get_batch_evaluation(batchEvaluationId=job_id),
                         lambda j: j["status"] in _DONE, min(600.0, ctx.time_left() - 120),
                         "the control batch evaluation to reach a terminal status")
    assert finished["status"] == "COMPLETED", (
        f"the control batch evaluation ended {finished['status']!r}: {finished.get('errorDetails')!r}"
    )
    stream = finished["outputConfig"]["cloudWatchConfig"]["logStreamName"]
    assert stream == f"run-{job_id}", (
        f"the control job reports a {len(stream)}-character result log stream, expected 'run-' and its own id"
    )
    records = _wait_for(lambda: _result_records(logs, own, stream), lambda r: len(r) >= 1,
                        120, "the control's result to arrive in the caller's own log group")
    assert [r["attributes"]["session.id"] for r in records] == [session], (
        f"the caller's own result log group holds {len(records)} result(s), expected one for the session"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
