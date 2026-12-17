"""start-batch-evaluation-aws-metrics-namespace-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-batch-evaluation-aws-metrics-namespace-rejected"
GROUP = "batch-evaluation"
SERVICES = ["bedrock-agentcore"]

_DONE = {"COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED"}


def _swallow_missing(undo):
    """A cleanup that treats only ResourceNotFoundException as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return run_undo


def _retire_job(agentcore, job_id):
    """Wait for the job to settle, delete it, then wait until a read no longer finds it."""
    deadline = time.monotonic() + 240.0
    deleted = False
    while True:
        try:
            status = agentcore.get_batch_evaluation(batchEvaluationId=job_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if not deleted and status in _DONE:
            try:
                agentcore.delete_batch_evaluation(batchEvaluationId=job_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            deleted = True
        if time.monotonic() > deadline:
            raise AssertionError(f"teardown: batch evaluation still present at {status!r}")
        time.sleep(2.0)


def _start(agentcore, name, log_group, results, namespace):
    return agentcore.start_batch_evaluation(
        batchEvaluationName=name,
        evaluators=[{"evaluatorId": "Builtin.Helpfulness"}],
        dataSourceConfig={
            "cloudWatchLogs": {"serviceNames": ["sim2real-probe.DEFAULT"], "logGroupNames": [log_group]}
        },
        outputConfig={"cloudWatchConfig": {"logGroupName": results, "metricsNamespace": namespace}},
        tags={"sim2real": CHECK},
    )


def _job_names(agentcore):
    names = []
    token = None
    for _ in range(30):
        page = agentcore.list_batch_evaluations(**({"nextToken": token} if token else {}))
        names.extend(j["batchEvaluationName"] for j in page.get("batchEvaluations", []))
        token = page.get("nextToken")
        if not token:
            return names
    raise AssertionError("ListBatchEvaluations still paging after 30 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """StartBatchEvaluation refuses a result metrics namespace beginning with AWS/ and starts no
    job, while the same request naming a customer namespace starts one that keeps that namespace.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-start.html
    """
    agentcore = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")

    source = ctx.unique_name("/sim2real/agc-batch-ns-")
    logs.create_log_group(logGroupName=source, tags={"sim2real": CHECK})
    ctx.on_cleanup(_swallow_missing(lambda: logs.delete_log_group(logGroupName=source)))
    results = ctx.unique_name("/sim2real/agc-batch-ns-out-")
    logs.create_log_group(logGroupName=results, tags={"sim2real": CHECK})
    ctx.on_cleanup(_swallow_missing(lambda: logs.delete_log_group(logGroupName=results)))

    stem = ctx.unique_name("s2rns").replace("-", "_")[:40]
    refused_name = f"{stem}_aws"
    try:
        accepted = _start(agentcore, refused_name, source, results, "AWS/Sim2RealEvaluations")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(lambda jid=accepted["batchEvaluationId"]: _retire_job(agentcore, jid))
        raise AssertionError(f"a metrics namespace under AWS/ was accepted: status {accepted['status']!r}")
    want = ("ValidationException", "metricsNamespace must not use the reserved 'AWS/' prefix.")
    assert got == want, f"refusal (code, message) was {got!r}, expected {want!r}"

    good_name = f"{stem}_own"
    started = _start(agentcore, good_name, source, results, "Sim2Real/Evaluations")
    job_id = started["batchEvaluationId"]
    ctx.on_cleanup(lambda: _retire_job(agentcore, job_id))
    read = agentcore.get_batch_evaluation(batchEvaluationId=job_id)
    kept = read["outputConfig"]["cloudWatchConfig"]["metricsNamespace"]
    assert kept == "Sim2Real/Evaluations", f"GetBatchEvaluation reports metricsNamespace {kept!r}"

    names = _job_names(agentcore)
    assert good_name in names, f"the accepted job is missing from ListBatchEvaluations ({len(names)} listed)"
    assert refused_name not in names, (
        f"the refused request left a job named {refused_name!r} in ListBatchEvaluations"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
