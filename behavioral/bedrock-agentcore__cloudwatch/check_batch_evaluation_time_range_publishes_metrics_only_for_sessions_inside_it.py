"""batch-evaluation-time-range-publishes-metrics-only-for-sessions-inside-it."""
from __future__ import annotations

import datetime
import json
import secrets
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluation-time-range-publishes-metrics-only-for-sessions-inside-it"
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
    scope = {"name": "opentelemetry.instrumentation.circulation_desk", "version": "2.1"}
    spans = [{
        "resource": origin, "scope": scope, "traceId": trace, "spanId": parent,
        "name": "invoke_agent CirculationDesk", "kind": "INTERNAL", "status": {"code": "OK"},
        "startTimeUnixNano": ended_ns - 6_000_000_000, "endTimeUnixNano": ended_ns,
        "attributes": {
            "session.id": session, "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "CirculationDesk", "gen_ai.task.input": "Renew my loan of Middlemarch.",
            "gen_ai.task.output": "Your loan of Middlemarch is renewed for three weeks.",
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


def _job_scores(cw, namespace: str, service: str, job_arn: str) -> tuple[list, list]:
    """(SampleCount, Sum) of the evaluator's metric for one job over a window spanning every session."""
    dims = [{"Name": "service.name", "Value": service}, {"Name": "evaluationJobId", "Value": job_arn}]
    metric = {"Namespace": namespace, "MetricName": _SCORER, "Dimensions": dims}
    now = datetime.datetime.now(datetime.timezone.utc)
    answer = cw.get_metric_data(
        MetricDataQueries=[
            {"Id": "n", "MetricStat": {"Metric": metric, "Period": 25200, "Stat": "SampleCount"}},
            {"Id": "s", "MetricStat": {"Metric": metric, "Period": 25200, "Stat": "Sum"}},
        ],
        StartTime=now - datetime.timedelta(hours=5), EndTime=now + datetime.timedelta(hours=2))
    by_id = {r["Id"]: r["Values"] for r in answer["MetricDataResults"]}
    return by_id["n"], by_id["s"]


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch evaluation filtered by a timeRange with startTime and endTime publishes CloudWatch scores
    only for the session inside it: one 1.0, while the same logs unfiltered publish three summing to 1.0.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-start.html
    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/results-and-output.html
    """
    agc = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")
    cw = ctx.client("cloudwatch")

    spans_group = ctx.unique_name("/sim2real/xsvc-agc-window-spans-")
    logs.create_log_group(logGroupName=spans_group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=spans_group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=spans_group, logStreamName="desk")

    service = ctx.unique_name("sim2real-circulation-desk-")
    namespace = "Sim2Real/" + ctx.unique_name("window-")
    now = datetime.datetime.now(datetime.timezone.utc)
    before, inside, after = (f"sim2real-desk-{uuid.uuid4().hex}" for _ in range(3))
    # A Logs query window must not end before its log group exists, so the window ends at creation.
    created_ms = logs.describe_log_groups(logGroupNamePrefix=spans_group)["logGroups"][0]["creationTime"]
    window_end = datetime.datetime.fromtimestamp(-(-created_ms // 1000), datetime.timezone.utc)
    window = {"startTime": (now - datetime.timedelta(minutes=75)).replace(microsecond=0), "endTime": window_end}

    def write(session: str, at_ms: int) -> int:
        lines = _library_turn(service, session, at_ms * 1_000_000)
        logs.put_log_events(logGroupName=spans_group, logStreamName="desk",
                            logEvents=[{"timestamp": at_ms, "message": m} for m in lines])
        return len(lines)

    written = write(before, int((now - datetime.timedelta(minutes=100)).timestamp() * 1000))
    written += write(inside, int((now - datetime.timedelta(minutes=50)).timestamp() * 1000))
    earliest = int(now.timestamp()) - 6000
    _poll(lambda: _insights_count(logs, spans_group, earliest), lambda n: n == written,
          240, "the earlier sessions' span events searchable")
    # Written once the earlier sessions are searchable, the last session ends after the window does.
    after_ms = max(int(time.time() * 1000), int(window_end.timestamp() * 1000) + 1000)
    written += write(after, after_ms)
    _poll(lambda: _insights_count(logs, spans_group, earliest), lambda n: n == written,
          240, f"all {written} span events searchable")

    # Only the session inside the range matches its expected tools, so a 1.0 names which one was scored.
    expected = {before: list(reversed(_STEPS)), inside: list(_STEPS), after: list(reversed(_STEPS))}
    metadata = [{"sessionId": s, "groundTruth": {"inline": {"expectedTrajectory": {"toolNames": t}}}}
                for s, t in expected.items()]

    def evaluate(label: str, filter_config: dict | None) -> dict:
        results = ctx.unique_name(f"/sim2real/xsvc-agc-window-{label}-")
        logs.create_log_group(logGroupName=results, tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=results),
                                 "ResourceNotFoundException"))
        source = {"serviceNames": [service], "logGroupNames": [spans_group]}
        if filter_config:
            source["filterConfig"] = filter_config
        job_id = agc.start_batch_evaluation(
            batchEvaluationName=f"Sim2RealWindow_{label}_{uuid.uuid4().hex[:10]}",
            evaluators=[{"evaluatorId": _SCORER}],
            dataSourceConfig={"cloudWatchLogs": source},
            evaluationMetadata={"sessionMetadata": metadata},
            outputConfig={"cloudWatchConfig": {"logGroupName": results, "metricsNamespace": namespace}},
            clientToken=str(uuid.uuid4()),
        )["batchEvaluationId"]
        ctx.on_cleanup(_teardown(lambda: _finish_and_delete(agc, job_id), "ResourceNotFoundException"))
        job = _poll(lambda: agc.get_batch_evaluation(batchEvaluationId=job_id),
                    lambda j: j["status"] in _TERMINAL, min(_JOB_BUDGET_S, (ctx.time_left() or 900.0) - 150),
                    f"the {label} batch evaluation terminal")
        assert job["status"] == "COMPLETED", (
            f"the {label} batch evaluation ended {job['status']!r} with {job.get('errorDetails')!r}"
        )
        return job

    # One job at a time keeps this check to a single active batch evaluation.
    windowed = evaluate("window", {"timeRange": window})
    unfiltered = evaluate("all", None)
    for label, job, want in (("unfiltered", unfiltered, 3), ("windowed", windowed, 1)):
        counted = [(s["evaluatorId"], s["totalEvaluated"]) for s in job["evaluationResults"]["evaluatorSummaries"]]
        assert counted == [(_SCORER, want)], (
            f"the {label} job's evaluator summary counted {counted!r}, expected {want}"
        )

    control = _poll(lambda: _job_scores(cw, namespace, service, unfiltered["batchEvaluationArn"]),
                    lambda v: v[0] == [3.0], min(_METRIC_BUDGET_S, (ctx.time_left() or 900.0) - 120),
                    "the unfiltered job's three scores in CloudWatch")
    assert control == ([3.0], [1.0]), (
        f"the unfiltered job published {control[0]!r} sample(s) summing to {control[1]!r}, "
        "expected [3.0] summing to [1.0]"
    )
    scored = _poll(lambda: _job_scores(cw, namespace, service, windowed["batchEvaluationArn"]),
                   lambda v: bool(v[0]), min(_METRIC_BUDGET_S, (ctx.time_left() or 900.0) - 60),
                   "the windowed job's scores in CloudWatch")
    assert scored == ([1.0], [1.0]), (
        f"the timeRange-filtered job published {scored[0]!r} sample(s) summing to {scored[1]!r}, "
        "expected one 1.0: the session inside the range, not those before or after it"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
