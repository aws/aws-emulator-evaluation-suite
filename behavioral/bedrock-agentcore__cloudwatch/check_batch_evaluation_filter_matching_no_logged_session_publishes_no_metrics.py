"""batch-evaluation-filter-matching-no-logged-session-publishes-no-metrics."""
from __future__ import annotations

import datetime
import json
import secrets
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluation-filter-matching-no-logged-session-publishes-no-metrics"
GROUP = "evaluation-filters"
SERVICES = ["bedrock-agentcore", "cloudwatch"]

_SCORER = "Builtin.TrajectoryExactOrderMatch"
_STEPS = ["search_catalog", "reserve_copy"]
_TERMINAL = {"COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED"}
_JOB_BUDGET_S = 420.0
_METRIC_BUDGET_S = 300.0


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


def _poll(fetch, accept, limit_s: float, label: str):
    """Repeat ``fetch()`` until ``accept`` takes its result; fail naming ``label`` after ``limit_s``."""
    stop = time.monotonic() + limit_s
    gap = 1.0
    while True:
        got = fetch()
        if accept(got):
            return got
        if time.monotonic() >= stop:
            raise AssertionError(f"{label} not reached within {limit_s:.0f}s; last result {got!r}")
        time.sleep(gap)
        gap = min(4.0, gap * 1.6)


def _library_turn(service: str, session: str, ended_ns: int) -> list[str]:
    """An agent turn of ``session``: an invoke_agent span with one execute_tool child per step."""
    trace, parent = secrets.token_hex(16), secrets.token_hex(8)
    origin = {"attributes": {"service.name": service}}
    scope = {"name": "opentelemetry.instrumentation.reference_desk", "version": "0.9"}
    spans = [{
        "resource": origin, "scope": scope, "traceId": trace, "spanId": parent,
        "name": "invoke_agent ReferenceDesk", "kind": "INTERNAL", "status": {"code": "OK"},
        "startTimeUnixNano": ended_ns - 6_000_000_000, "endTimeUnixNano": ended_ns,
        "attributes": {
            "session.id": session, "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "ReferenceDesk", "gen_ai.task.input": "Is Middlemarch on the shelf?",
            "gen_ai.task.output": "Yes, two copies of Middlemarch are on the shelf.",
        },
    }]
    for n, step in enumerate(_STEPS):
        span = secrets.token_hex(8)
        opened = ended_ns - 5_000_000_000 + n * 2_000_000_000
        spans.append({
            "resource": origin, "scope": scope, "traceId": trace, "spanId": span,
            "parentSpanId": parent, "name": f"execute_tool {step}", "kind": "INTERNAL",
            "status": {"code": "OK"}, "startTimeUnixNano": opened,
            "endTimeUnixNano": opened + 400_000_000,
            "attributes": {
                "session.id": session, "gen_ai.operation.name": "execute_tool",
                "gen_ai.tool.name": step, "gen_ai.tool.call.id": f"tool-{span}",
                "gen_ai.tool.call.arguments": json.dumps({"title": "Middlemarch"}),
                "gen_ai.tool.call.result": json.dumps({"ok": True}),
            },
        })
    return [json.dumps(s) for s in spans]


def _insights_count(logs, group: str, since_s: int) -> int:
    """The number of events a completed Logs Insights query finds in ``group``."""
    qid = logs.start_query(logGroupNames=[group], startTime=since_s - 900,
                           endTime=int(time.time()) + 900, queryString="fields @message | limit 200")["queryId"]
    done = _poll(lambda: logs.get_query_results(queryId=qid),
                 lambda r: r["status"] in ("Complete", "Failed", "Cancelled", "Timeout"),
                 90, "a Logs Insights query result")
    assert done["status"] == "Complete", f"a Logs Insights query ended {done['status']!r}"
    return len(done["results"])


def _finish_and_delete(agc, job_id: str) -> None:
    """Wait for the batch evaluation to be terminal, delete it, then read it gone."""
    _poll(lambda: agc.get_batch_evaluation(batchEvaluationId=job_id)["status"],
          lambda s: s in _TERMINAL, 300, f"batch evaluation {job_id} terminal before delete")
    agc.delete_batch_evaluation(batchEvaluationId=job_id)

    def absent() -> bool:
        try:
            agc.get_batch_evaluation(batchEvaluationId=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _poll(absent, bool, 120, f"batch evaluation {job_id} gone after delete")


def _namespace_jobs(cw, namespace: str) -> set[str]:
    """The evaluationJobId values that metrics in ``namespace`` carry."""
    found = set()
    for page in cw.get_paginator("list_metrics").paginate(Namespace=namespace):
        for metric in page["Metrics"]:
            found |= {d["Value"] for d in metric["Dimensions"] if d["Name"] == "evaluationJobId"}
    return found


def _job_scores(cw, namespace: str, service: str, job_arn: str) -> tuple[list, list]:
    """(SampleCount, Sum) of the evaluator's metric for one job over a window around now."""
    dims = [{"Name": "service.name", "Value": service}, {"Name": "evaluationJobId", "Value": job_arn}]
    metric = {"Namespace": namespace, "MetricName": _SCORER, "Dimensions": dims}
    now = datetime.datetime.now(datetime.timezone.utc)
    answer = cw.get_metric_data(
        MetricDataQueries=[
            {"Id": "n", "MetricStat": {"Metric": metric, "Period": 14400, "Stat": "SampleCount"}},
            {"Id": "s", "MetricStat": {"Metric": metric, "Period": 14400, "Stat": "Sum"}},
        ],
        StartTime=now - datetime.timedelta(hours=3), EndTime=now + datetime.timedelta(hours=1))
    by_id = {r["Id"]: r["Values"] for r in answer["MetricDataResults"]}
    return by_id["n"], by_id["s"]


@tags("axis:negative-delivery", "cap:c2", "cap:c4", "concern:data-plane", "concern:metrics",
      "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch evaluation whose sessionIds name only a session absent from the logs ends FAILED and
    publishes no CloudWatch metric, while a twin naming a logged session publishes its 1.0 there.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-start.html
    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/results-and-output.html
    """
    agc = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")
    cw = ctx.client("cloudwatch")

    spans_group = ctx.unique_name("/sim2real/xsvc-agc-nomatch-spans-")
    logs.create_log_group(logGroupName=spans_group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=spans_group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=spans_group, logStreamName="desk")

    service = ctx.unique_name("sim2real-reference-desk-")
    namespace = "Sim2Real/" + ctx.unique_name("nomatch-")
    logged, never_logged = (f"sim2real-desk-{uuid.uuid4().hex}" for _ in range(2))
    since = int(time.time())
    lines = _library_turn(service, logged, time.time_ns())
    logs.put_log_events(logGroupName=spans_group, logStreamName="desk",
                        logEvents=[{"timestamp": int(time.time() * 1000), "message": m} for m in lines])
    _poll(lambda: _insights_count(logs, spans_group, since), lambda n: n == len(lines),
          240, f"all {len(lines)} span events searchable")

    metadata = [{"sessionId": s, "groundTruth": {"inline": {"expectedTrajectory": {"toolNames": list(_STEPS)}}}}
                for s in (logged, never_logged)]

    def evaluate(label: str, session: str) -> dict:
        results = ctx.unique_name(f"/sim2real/xsvc-agc-nomatch-{label}-")
        logs.create_log_group(logGroupName=results, tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=results),
                                 "ResourceNotFoundException"))
        job_id = agc.start_batch_evaluation(
            batchEvaluationName=f"Sim2RealNoMatch_{label}_{uuid.uuid4().hex[:10]}",
            evaluators=[{"evaluatorId": _SCORER}],
            dataSourceConfig={"cloudWatchLogs": {
                "serviceNames": [service], "logGroupNames": [spans_group],
                "filterConfig": {"sessionIds": [session]},
            }},
            evaluationMetadata={"sessionMetadata": metadata},
            outputConfig={"cloudWatchConfig": {"logGroupName": results, "metricsNamespace": namespace}},
            clientToken=str(uuid.uuid4()),
        )["batchEvaluationId"]
        ctx.on_cleanup(_teardown(lambda: _finish_and_delete(agc, job_id), "ResourceNotFoundException"))
        return _poll(lambda: agc.get_batch_evaluation(batchEvaluationId=job_id),
                     lambda j: j["status"] in _TERMINAL, min(_JOB_BUDGET_S, (ctx.time_left() or 900.0) - 150),
                     f"the {label} batch evaluation terminal")

    # One job at a time keeps this check to a single active batch evaluation.
    empty = evaluate("absent", never_logged)
    twin = evaluate("logged", logged)
    assert twin["status"] == "COMPLETED", (
        f"the twin batch evaluation ended {twin['status']!r} with {twin.get('errorDetails')!r}"
    )
    assert empty["status"] == "FAILED", (
        f"the job naming an unlogged session ended {empty['status']!r}, expected FAILED"
    )
    tally = empty.get("evaluationResults") or {}
    got = (tally.get("totalNumberOfSessions"), tally.get("numberOfSessionsFailed"), tally.get("numberOfSessionsCompleted"))
    assert got == (1, 1, 0), f"the failed job's session tally is {tally!r}"

    control = _poll(lambda: _job_scores(cw, namespace, service, twin["batchEvaluationArn"]),
                    lambda v: bool(v[0]), min(_METRIC_BUDGET_S, (ctx.time_left() or 900.0) - 90),
                    "the twin job's score in CloudWatch")
    assert control == ([1.0], [1.0]), (
        f"the twin job published {control[0]!r} sample(s) summing to {control[1]!r}, expected one 1.0"
    )
    listed = _poll(lambda: _namespace_jobs(cw, namespace), lambda j: twin["batchEvaluationArn"] in j,
                   min(_METRIC_BUDGET_S, (ctx.time_left() or 900.0) - 60), "the twin job's metric in ListMetrics")
    assert listed == {twin["batchEvaluationArn"]}, (
        f"ListMetrics shows {len(listed)} job(s) in the namespace, expected only the twin's; "
        f"the job naming an unlogged session appears: {empty['batchEvaluationArn'] in listed!r}"
    )
    stray = _job_scores(cw, namespace, service, empty["batchEvaluationArn"])
    assert stray == ([], []), f"the job naming an unlogged session published {stray!r}, expected nothing"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
