"""batch-evaluation-session-ids-filter-publishes-metrics-only-for-listed-sessions."""
from __future__ import annotations

import datetime
import json
import secrets
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluation-session-ids-filter-publishes-metrics-only-for-listed-sessions"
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
    scope = {"name": "opentelemetry.instrumentation.library_desk", "version": "2.1"}
    spans = [{
        "resource": origin, "scope": scope, "traceId": trace, "spanId": parent,
        "name": "invoke_agent LibraryDesk", "kind": "INTERNAL", "status": {"code": "OK"},
        "startTimeUnixNano": ended_ns - 6_000_000_000, "endTimeUnixNano": ended_ns,
        "attributes": {
            "session.id": session, "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "LibraryDesk", "gen_ai.task.input": "Hold a copy of Middlemarch.",
            "gen_ai.task.output": "A copy of Middlemarch is held for you at the front desk.",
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


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:metrics", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch evaluation filtered by sessionIds publishes CloudWatch scores for the listed sessions
    only: two samples summing to 1.0, while the same logs unfiltered publish three summing to 2.0.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-start.html
    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/results-and-output.html
    """
    agc = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")
    cw = ctx.client("cloudwatch")

    spans_group = ctx.unique_name("/sim2real/xsvc-agc-idfilter-spans-")
    logs.create_log_group(logGroupName=spans_group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=spans_group),
                             "ResourceNotFoundException"))
    logs.create_log_stream(logGroupName=spans_group, logStreamName="desk")

    service = ctx.unique_name("sim2real-library-desk-")
    namespace = "Sim2Real/" + ctx.unique_name("idfilter-")
    kept_match, kept_miss, left_out = (f"sim2real-desk-{uuid.uuid4().hex}" for _ in range(3))
    since = int(time.time())
    lines: list[str] = []
    for session in (kept_match, kept_miss, left_out):
        lines += _library_turn(service, session, time.time_ns())
    logs.put_log_events(logGroupName=spans_group, logStreamName="desk",
                        logEvents=[{"timestamp": int(time.time() * 1000), "message": m} for m in lines])
    _poll(lambda: _insights_count(logs, spans_group, since), lambda n: n == len(lines),
          240, f"all {len(lines)} span events searchable")

    # The unlisted session's expected tools match its own, so it would add a 1.0 if it were scored.
    expected = {kept_match: list(_STEPS), kept_miss: list(reversed(_STEPS)), left_out: list(_STEPS)}
    metadata = [{"sessionId": s, "groundTruth": {"inline": {"expectedTrajectory": {"toolNames": t}}}}
                for s, t in expected.items()]

    def evaluate(label: str, filter_config: dict | None) -> dict:
        results = ctx.unique_name(f"/sim2real/xsvc-agc-idfilter-{label}-")
        logs.create_log_group(logGroupName=results, tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=results),
                                 "ResourceNotFoundException"))
        source = {"serviceNames": [service], "logGroupNames": [spans_group]}
        if filter_config:
            source["filterConfig"] = filter_config
        job_id = agc.start_batch_evaluation(
            batchEvaluationName=f"Sim2RealIdFilter_{label}_{uuid.uuid4().hex[:10]}",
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
    listed = evaluate("listed", {"sessionIds": [kept_match, kept_miss]})
    unfiltered = evaluate("all", None)

    control = _poll(lambda: _job_scores(cw, namespace, service, unfiltered["batchEvaluationArn"]),
                    lambda v: v[0] == [3.0], min(_METRIC_BUDGET_S, (ctx.time_left() or 900.0) - 120),
                    "the unfiltered job's three scores in CloudWatch")
    assert control == ([3.0], [2.0]), (
        f"the unfiltered job published {control[0]!r} sample(s) summing to {control[1]!r}, "
        "expected [3.0] summing to [2.0]"
    )
    filtered = _poll(lambda: _job_scores(cw, namespace, service, listed["batchEvaluationArn"]),
                     lambda v: bool(v[0]), min(_METRIC_BUDGET_S, (ctx.time_left() or 900.0) - 60),
                     "the filtered job's scores in CloudWatch")
    assert filtered == ([2.0], [1.0]), (
        f"the sessionIds-filtered job published {filtered[0]!r} sample(s) summing to {filtered[1]!r}, "
        "expected [2.0] summing to [1.0]: the listed match and miss, not the unlisted session"
    )

    counted = [(s["evaluatorId"], s["totalEvaluated"]) for s in listed["evaluationResults"]["evaluatorSummaries"]]
    assert counted == [(_SCORER, 2)], f"the filtered job's evaluator summary counted {counted!r}, expected 2"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
