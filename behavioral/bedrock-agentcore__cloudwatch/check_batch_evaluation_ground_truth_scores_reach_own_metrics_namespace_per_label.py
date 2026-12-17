"""batch-evaluation-ground-truth-scores-reach-own-metrics-namespace-per-label."""
from __future__ import annotations

import datetime
import json
import re
import secrets
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluation-ground-truth-scores-reach-own-metrics-namespace-per-label"
GROUP = "evaluation-metrics"
SERVICES = ["bedrock-agentcore", "cloudwatch"]

_EVALUATOR = "Builtin.TrajectoryExactOrderMatch"
_TOOLS = ["lookup_parcel", "notify_customer"]
_DONE = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED")
_SCOPE = {"name": "opentelemetry.instrumentation.parcel_desk", "version": "1.0"}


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
        "name": "invoke_agent ParcelDesk", "kind": "INTERNAL", "status": {"code": "OK"},
        "startTimeUnixNano": finished - 5_000_000_000, "endTimeUnixNano": finished,
        "attributes": {
            "session.id": session, "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "ParcelDesk", "gen_ai.task.input": request,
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
                "gen_ai.tool.call.arguments": json.dumps({"parcel": step + 90}),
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


def _metric_query(namespace: str, dims: dict[str, str], stat: str, query_id: str) -> dict:
    """A GetMetricData query for the evaluator's metric under ``dims``."""
    return {"Id": query_id, "MetricStat": {"Metric": {
        "Namespace": namespace, "MetricName": _EVALUATOR,
        "Dimensions": [{"Name": k, "Value": v} for k, v in dims.items()],
    }, "Period": 10800, "Stat": stat}}


def _metric_values(cw, queries: list[dict]) -> dict[str, list]:
    """Each query id's datapoints over one bucket spanning the last two hours and the next one."""
    now = datetime.datetime.now(datetime.timezone.utc)
    answer = cw.get_metric_data(MetricDataQueries=queries, StartTime=now - datetime.timedelta(hours=2),
                                EndTime=now + datetime.timedelta(hours=1))
    return {r["Id"]: r["Values"] for r in answer["MetricDataResults"]}


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """Ground truth decides each session's trajectory score, and the batch evaluation publishes the
    scores to the caller's metrics namespace: one 1.0 under label Yes for the session whose tools
    match it, one 0.0 under label No for the one whose expected tools differ.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-start.html
    """
    agc = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")
    cw = ctx.client("cloudwatch")

    source = ctx.unique_name("/sim2real/xsvc-agc-metrics-src-")
    results = ctx.unique_name("/sim2real/xsvc-agc-metrics-out-")
    for group in (source, results):
        logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                                 "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=source, logStreamName="agent-spans")

    service = ctx.unique_name("sim2real-parcel-desk-")
    namespace = "Sim2Real/" + ctx.unique_name("evaluations-")
    matching, differing = (f"sim2real-{uuid.uuid4().hex}" for _ in range(2))
    since = int(time.time())
    lines = _session_spans(service, matching, "Track parcel 90.", "Parcel 90 arrives tomorrow.")
    lines += _session_spans(service, differing, "Track parcel 91.", "Parcel 91 arrives today.")
    stamp = int(time.time() * 1000)
    logs.put_log_events(logGroupName=source, logStreamName="agent-spans",
                        logEvents=[{"timestamp": stamp, "message": line} for line in lines])
    _wait_for(lambda: _searchable_rows(logs, source, since), lambda n: n == len(lines),
              240, f"all {len(lines)} span events to become searchable")

    def truth(tools: list[str]) -> dict:
        return {"inline": {"expectedTrajectory": {"toolNames": tools}}}

    job_name = "Sim2RealMetrics" + uuid.uuid4().hex[:12]
    started = agc.start_batch_evaluation(
        batchEvaluationName=job_name,
        evaluators=[{"evaluatorId": _EVALUATOR}],
        dataSourceConfig={"cloudWatchLogs": {
            "serviceNames": [service], "logGroupNames": [source],
            "filterConfig": {"sessionIds": [matching, differing]},
        }},
        evaluationMetadata={"sessionMetadata": [
            {"sessionId": matching, "groundTruth": truth(list(_TOOLS))},
            {"sessionId": differing, "groundTruth": truth(list(reversed(_TOOLS)))},
        ]},
        outputConfig={"cloudWatchConfig": {"logGroupName": results, "metricsNamespace": namespace}},
        clientToken=str(uuid.uuid4()),
    )
    job_id = started["batchEvaluationId"]
    ctx.on_cleanup(_teardown(lambda: _retire_job(agc, job_id), "ResourceNotFoundException"))
    assert re.fullmatch(re.escape(job_name) + r"-[a-zA-Z0-9]{10}", job_id), (
        f"StartBatchEvaluation returned a {len(job_id)}-character batchEvaluationId that is not "
        f"the job name followed by '-' and 10 alphanumerics"
    )

    finished = _wait_for(lambda: agc.get_batch_evaluation(batchEvaluationId=job_id),
                         lambda j: j["status"] in _DONE, min(600.0, ctx.time_left() - 120),
                         "the batch evaluation to reach a terminal status")
    assert finished["status"] == "COMPLETED", (
        f"the batch evaluation ended {finished['status']!r} with errors {finished.get('errorDetails')!r}"
    )
    reported = finished["outputConfig"]["cloudWatchConfig"]["metricsNamespace"]
    assert reported == namespace, f"the job reports metrics namespace {reported!r}, expected {namespace!r}"
    summary = finished["evaluationResults"]["evaluatorSummaries"]
    assert [(s["evaluatorId"], s["totalEvaluated"], s["statistics"].get("averageScore")) for s in summary] == [
        (_EVALUATOR, 2, 0.5)], f"the job's evaluator summary is {summary!r}, expected 2 evaluated averaging 0.5"

    arn = finished["batchEvaluationArn"]
    assert arn == f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:batch-evaluate/{job_id}", (
        f"the job reports a {len(arn)}-character batchEvaluationArn, expected this Region and "
        f"account's batch-evaluate ARN for its own id"
    )
    job = {"service.name": service, "evaluationJobId": arn}
    queries = [
        _metric_query(namespace, job, "SampleCount", "alln"),
        _metric_query(namespace, job, "Sum", "allsum"),
        _metric_query(namespace, {**job, "label": "Yes"}, "SampleCount", "yesn"),
        _metric_query(namespace, {**job, "label": "Yes"}, "Sum", "yessum"),
        _metric_query(namespace, {**job, "label": "No"}, "SampleCount", "non"),
        _metric_query(namespace, {**job, "label": "No"}, "Sum", "nosum"),
    ]
    values = _wait_for(lambda: _metric_values(cw, queries),
                       lambda v: v["alln"] == [2.0] and v["yesn"] and v["non"],
                       300, "both session scores to reach CloudWatch")
    assert (values["alln"], values["allsum"]) == ([2.0], [1.0]), (
        f"the job's scores in CloudWatch are {values['alln']!r} sample(s) summing to "
        f"{values['allsum']!r}, expected [2.0] summing to [1.0]"
    )
    assert (values["yesn"], values["yessum"]) == ([1.0], [1.0]), (
        f"label Yes holds {values['yesn']!r} sample(s) summing to {values['yessum']!r}, expected one 1.0"
    )
    assert (values["non"], values["nosum"]) == ([1.0], [0.0]), (
        f"label No holds {values['non']!r} sample(s) summing to {values['nosum']!r}, expected one 0.0"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
