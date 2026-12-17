"""batch-evaluation-aws-prefixed-metrics-namespace-rejected."""
from __future__ import annotations

import datetime as dt
import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluation-aws-prefixed-metrics-namespace-rejected"
GROUP = "evaluations"
SERVICES = ["bedrock-agentcore", "cloudwatch"]

_ENDED = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED")
_SCORER = "Builtin.Helpfulness"
_PREFIX_MESSAGE = "metricsNamespace must not use the reserved 'AWS/' prefix."


def _rejection(call):
    """(code, message) of the ClientError ``call`` raises; acceptance raises an AssertionError."""
    try:
        accepted = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, expected a refusal: {accepted!r}")


@tags("axis:rejection", "cap:c1", "concern:metrics", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A metricsNamespace starting AWS/ is refused and no job starts; the same request with a
    custom namespace publishes the evaluator's score to CloudWatch there, equal to the job average.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-start.html
    """
    agentcore = ctx.client("bedrock-agentcore")
    cloudwatch = ctx.client("cloudwatch")
    logs = ctx.client("logs")
    key = ctx.unique_name("sim2real-xsvc-bmns-")
    source = f"/sim2real/{key}/otel"
    results_group = f"/sim2real/{key}/judged"
    service = f"{key}.DEFAULT"
    refused_ns = f"AWS/{key}"
    custom_ns = f"Evaluations/{key}"

    logs.create_log_group(logGroupName=source, tags={"sim2real": CHECK})
    ctx.on_cleanup(_absent_ok(lambda: logs.delete_log_group(logGroupName=source)))
    ctx.on_cleanup(_absent_ok(lambda: logs.delete_log_group(logGroupName=results_group)))
    opened = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=5)
    _write_turn(logs, source, service)

    job_name = "metricns_" + uuid.uuid4().hex[:20]

    def start(namespace):
        return agentcore.start_batch_evaluation(
            batchEvaluationName=job_name,
            evaluators=[{"evaluatorId": _SCORER}],
            dataSourceConfig={"cloudWatchLogs": {"serviceNames": [service],
                                                 "logGroupNames": [source]}},
            outputConfig={"cloudWatchConfig": {"logGroupName": results_group,
                                               "metricsNamespace": namespace}},
            tags={"sim2real": CHECK},
        )

    code, message = _rejection(lambda: start(refused_ns))
    assert code == "ValidationException", f"the AWS/ namespace was refused with {code!r}"
    assert message == _PREFIX_MESSAGE, f"the refusal read {message!r}"
    assert _named(agentcore, job_name) == [], "the refused request created a job"

    job = start(custom_ns)["batchEvaluationId"]
    ctx.on_cleanup(lambda: _clear_job(agentcore, job))
    done = _retry(lambda: agentcore.get_batch_evaluation(batchEvaluationId=job),
                  lambda r: r["status"] in _ENDED, _left(ctx, 600.0), "the accepted job ended")
    assert done["status"] == "COMPLETED", (
        f"the accepted job ended {done['status']!r}: {done.get('errorDetails')!r}"
    )
    echoed = done["outputConfig"]["cloudWatchConfig"].get("metricsNamespace")
    assert echoed == custom_ns, f"the job reports namespace {echoed!r}, sent {custom_ns!r}"
    average = done["evaluationResults"]["evaluatorSummaries"][0]["statistics"]["averageScore"]

    published = _retry(lambda: _scores(cloudwatch, custom_ns, service, opened), bool,
                       _left(ctx, 300.0), f"a {_SCORER} datapoint in {custom_ns}")
    assert [p["Maximum"] for p in published] == [average], (
        f"{custom_ns} holds {published!r}, expected one datapoint of the job average {average!r}"
    )
    assert _scores(cloudwatch, refused_ns, service, opened) == [], (
        f"a datapoint reached the refused namespace {refused_ns!r}"
    )


def _write_turn(logs, group, service):
    """One OpenTelemetry GenAI invoke_agent span in the group's spans stream."""
    logs.create_log_stream(logGroupName=group, logStreamName="spans")
    t_end = time.time_ns()
    span = {
        "resource": {"attributes": {"service.name": service}},
        "scope": {"name": "opentelemetry.instrumentation.custom_agent"},
        "traceId": uuid.uuid4().hex,
        "spanId": uuid.uuid4().hex[10:26],
        "name": "invoke_agent math_tutor",
        "kind": "INTERNAL",
        "startTimeUnixNano": t_end - 2_500_000_000,
        "endTimeUnixNano": t_end,
        "durationNano": 2_500_000_000,
        "attributes": {
            "session.id": f"lesson-{uuid.uuid4().hex}",
            "gen_ai.operation.name": "invoke_agent",
            "gen_ai.agent.name": "math_tutor",
            "gen_ai.task.input": "What is seven multiplied by eight?",
            "gen_ai.task.output": "Seven multiplied by eight is fifty-six.",
        },
        "status": {"code": "OK"},
    }
    logs.put_log_events(logGroupName=group, logStreamName="spans", logEvents=[
        {"timestamp": t_end // 1_000_000, "message": json.dumps(span)}])


def _scores(cloudwatch, namespace, service, since):
    reply = cloudwatch.get_metric_statistics(
        Namespace=namespace, MetricName=_SCORER,
        Dimensions=[{"Name": "service.name", "Value": service}],
        StartTime=since, EndTime=dt.datetime.now(dt.timezone.utc) + dt.timedelta(minutes=5),
        Period=3600, Statistics=["Maximum"],
    )
    return reply["Datapoints"]


def _named(agentcore, name):
    hits, token = [], None
    while True:
        page = agentcore.list_batch_evaluations(**({"nextToken": token} if token else {}))
        hits += [j["batchEvaluationId"] for j in page["batchEvaluations"]
                 if j["batchEvaluationName"] == name]
        token = page.get("nextToken")
        if not token:
            return hits


def _clear_job(agentcore, job):
    """Delete the job after it ends; one still running at the deadline raises."""
    limit = time.monotonic() + 45.0
    while True:
        try:
            phase = agentcore.get_batch_evaluation(batchEvaluationId=job)["status"]
            if phase in _ENDED:
                agentcore.delete_batch_evaluation(batchEvaluationId=job)
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > limit:
            raise AssertionError(f"job {job} still {phase!r} at cleanup")
        time.sleep(2.0)


def _absent_ok(undo):
    def perform():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return perform


def _left(ctx, seconds):
    remaining = ctx.time_left()
    return seconds if remaining is None else max(5.0, min(seconds, remaining - 60.0))


def _retry(read, ok, timeout_s, what):
    limit = time.monotonic() + timeout_s
    step = 2.0
    got = read()
    while not ok(got):
        if time.monotonic() > limit:
            raise AssertionError(f"{what}: not within {timeout_s:.0f}s; last {got!r}")
        time.sleep(step)
        step = min(step * 1.5, 15.0)
        got = read()
    return got


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
