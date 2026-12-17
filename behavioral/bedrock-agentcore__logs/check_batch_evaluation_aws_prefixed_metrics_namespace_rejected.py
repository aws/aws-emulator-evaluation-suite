"""batch-evaluation-aws-prefixed-metrics-namespace-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluation-aws-prefixed-metrics-namespace-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore", "logs"]

_STOPPED_RUNNING = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED")
_AWS_PREFIX = ("ValidationException", "metricsNamespace must not use the reserved 'AWS/' prefix.")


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


def _retire(agc, job_id: str) -> None:
    """Once the job is no longer running, delete it."""
    deadline = time.monotonic() + 40.0
    while True:
        try:
            now = agc.get_batch_evaluation(batchEvaluationId=job_id)["status"]
            if now in _STOPPED_RUNNING:
                agc.delete_batch_evaluation(batchEvaluationId=job_id)
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"job remained {now!r} for 40s and was not deleted")
        time.sleep(2.0)


def _all_job_names(agc) -> set[str]:
    """Names of every batch evaluation the caller can list."""
    seen = set()
    for page in agc.get_paginator("list_batch_evaluations").paginate():
        seen |= {item["batchEvaluationName"] for item in page["batchEvaluations"]}
    return seen


def _names_after_listing(agc, wanted: str, budget_s: float = 60.0) -> set[str]:
    """Listed job names from the first read that includes ``wanted``; raise if none does."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = _all_job_names(agc)
        if wanted in seen:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"the control job never appeared in the list within {budget_s:.0f}s")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A metrics namespace starting with AWS/ is refused and starts no job, while a namespace of
    the caller's own over the same log group source starts one that reports that namespace."""
    agc = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")

    traces = ctx.unique_name("/sim2real-xsvc/agc-metrics-src-")
    logs.create_log_group(logGroupName=traces, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=traces), "ResourceNotFoundException"))

    suffix = uuid.uuid4().hex[:12]
    request = {
        "evaluators": [{"evaluatorId": "Builtin.Helpfulness"}],
        "dataSourceConfig": {"cloudWatchLogs": {"serviceNames": [ctx.unique_name("sim2real-agent-")],
                                                "logGroupNames": [traces]}},
        "tags": {"sim2real": CHECK},
    }
    refused_name = f"sim2real_awsns_{suffix}"
    try:
        slipped = agc.start_batch_evaluation(
            batchEvaluationName=refused_name, clientToken=uuid.uuid4().hex + "awsns0",
            outputConfig={"cloudWatchConfig": {"metricsNamespace": f"AWS/Sim2Real{suffix}"}}, **request)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(lambda j=slipped["batchEvaluationId"]: _retire(agc, j))
        raise AssertionError(f"an AWS/ metrics namespace was accepted, job {slipped['status']!r}")
    assert got == _AWS_PREFIX, f"the AWS/ metrics namespace answered {got!r}, not {_AWS_PREFIX!r}"

    own_ns = f"Sim2Real/Evaluations{suffix}"
    control_name = f"sim2real_ownns_{suffix}"
    started = agc.start_batch_evaluation(
        batchEvaluationName=control_name, clientToken=uuid.uuid4().hex + "ownns0",
        outputConfig={"cloudWatchConfig": {"metricsNamespace": own_ns}}, **request)
    job_id = started["batchEvaluationId"]
    ctx.on_cleanup(lambda: _retire(agc, job_id))
    read = agc.get_batch_evaluation(batchEvaluationId=job_id)
    assert read["outputConfig"]["cloudWatchConfig"]["metricsNamespace"] == own_ns, (
        f"the control job reports metrics namespace {read['outputConfig']['cloudWatchConfig'].get('metricsNamespace')!r},"
        f" not {own_ns!r}"
    )
    names = _names_after_listing(agc, control_name)
    assert refused_name not in names, "the refused request is listed beside the control job"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
