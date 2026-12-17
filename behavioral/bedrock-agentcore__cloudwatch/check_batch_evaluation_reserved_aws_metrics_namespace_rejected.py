"""batch-evaluation-reserved-aws-metrics-namespace-rejected."""
from __future__ import annotations

import datetime
import json
import re
import secrets
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluation-reserved-aws-metrics-namespace-rejected"
GROUP = "evaluation-metrics"
SERVICES = ["bedrock-agentcore", "cloudwatch"]

_EVALUATOR = "Builtin.TrajectoryExactOrderMatch"
_TOOLS = ["quote_policy", "bind_policy"]
_DONE = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED")
_SCOPE = {"name": "opentelemetry.instrumentation.cover_desk", "version": "1.0"}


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
        "name": "invoke_agent CoverDesk", "kind": "INTERNAL", "status": {"code": "OK"},
        "startTimeUnixNano": finished - 5_000_000_000, "endTimeUnixNano": finished,
        "attributes": {
            "session.id": session, "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "CoverDesk", "gen_ai.task.input": request,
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
                "gen_ai.tool.call.arguments": json.dumps({"policy": step + 5}),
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartBatchEvaluation refuses a metrics namespace with the reserved AWS/ prefix with
    ValidationException and starts no job, while the same request with the caller's own namespace
    starts one whose score reaches CloudWatch under that namespace.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-start.html
    """
    agc = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")
    cw = ctx.client("cloudwatch")

    source = ctx.unique_name("/sim2real/xsvc-agc-awsns-src-")
    results = ctx.unique_name("/sim2real/xsvc-agc-awsns-out-")
    for group in (source, results):
        logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(lambda g=group: logs.delete_log_group(logGroupName=g),
                                 "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=source, logStreamName="agent-spans")

    service = ctx.unique_name("sim2real-cover-desk-")
    session = f"sim2real-{uuid.uuid4().hex}"
    since = int(time.time())
    lines = _session_spans(service, session, "Bind policy 5 today.", "Policy 5 is bound.")
    stamp = int(time.time() * 1000)
    logs.put_log_events(logGroupName=source, logStreamName="agent-spans",
                        logEvents=[{"timestamp": stamp, "message": line} for line in lines])
    _wait_for(lambda: _searchable_rows(logs, source, since), lambda n: n == len(lines),
              240, f"all {len(lines)} span events to become searchable")

    def request(name: str, namespace: str) -> dict:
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
            "outputConfig": {"cloudWatchConfig": {"logGroupName": results, "metricsNamespace": namespace}},
            "clientToken": str(uuid.uuid4()),
        }

    suffix = ctx.unique_name("evaluations-")
    refused_name = "Sim2RealAwsNs" + uuid.uuid4().hex[:12]
    code, message = _refusal(lambda: agc.start_batch_evaluation(**request(refused_name, "AWS/" + suffix)))
    assert (code, message) == ("ValidationException", "metricsNamespace must not use the reserved 'AWS/' prefix."), (
        f"a metrics namespace starting 'AWS/' was refused with {code!r}: {message!r}"
    )
    assert refused_name not in _job_names(agc), "the refused request still left a batch evaluation behind"

    own = "Sim2Real/" + suffix
    control_name = "Sim2RealOwnNs" + uuid.uuid4().hex[:12]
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
    arn = finished["batchEvaluationArn"]
    assert arn == f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:batch-evaluate/{job_id}", (
        f"the job reports a {len(arn)}-character batchEvaluationArn, expected this Region and "
        f"account's batch-evaluate ARN for its own id"
    )
    job = {"service.name": service, "evaluationJobId": arn}
    queries = [_metric_query(own, job, "SampleCount", "n"), _metric_query(own, job, "Sum", "total")]
    values = _wait_for(lambda: _metric_values(cw, queries), lambda v: v["n"] == [1.0],
                       300, "the control's score to reach CloudWatch")
    assert values["total"] == [1.0], (
        f"the control's score in its own namespace sums to {values['total']!r}, expected [1.0]"
    )
    under_refused = [m["MetricName"] for m in cw.list_metrics(Namespace="AWS/" + suffix)["Metrics"]]
    assert under_refused == [], f"CloudWatch lists {len(under_refused)} metric(s) under the refused namespace"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
