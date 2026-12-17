"""start-batch-evaluation-source-with-names-and-prefixes-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-batch-evaluation-source-with-names-and-prefixes-rejected"
GROUP = "batch-evaluation"
SERVICES = ["bedrock-agentcore"]

_FINAL = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED")
_EXCLUSIVE = (
    "cloudWatchLogs must have exactly one of logGroupNames or logGroupNamePrefixes, not both"
)


def _gone_ok(undo, *absent_codes: str):
    """Wrap a delete so that only the resource's own absent codes are swallowed."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return call


def _rejected(send):
    """The error code and message ``send`` is refused with; acceptance raises."""
    try:
        reply = send()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"expected a refusal, the service accepted it: {reply!r}")


def _listed_names(agentcore) -> set:
    """Names of every batch evaluation in the Region, following nextToken."""
    seen: set = set()
    kwargs: dict = {}
    while True:
        page = agentcore.list_batch_evaluations(**kwargs)
        seen |= {row["batchEvaluationName"] for row in page["batchEvaluations"]}
        if not page.get("nextToken"):
            return seen
        kwargs = {"nextToken": page["nextToken"]}


def _retire(agentcore, job_id: str) -> None:
    """Stop a still-running job, wait until its status is final, and delete it."""
    try:
        agentcore.stop_batch_evaluation(batchEvaluationId=job_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ConflictException":
            raise
    for _ in range(90):
        if agentcore.get_batch_evaluation(batchEvaluationId=job_id)["status"] in _FINAL:
            break
        time.sleep(2)
    else:
        raise AssertionError("the batch evaluation never reached a final status after its stop")
    agentcore.delete_batch_evaluation(batchEvaluationId=job_id)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Log group names and log group name prefixes are mutually exclusive in a batch evaluation's
    source: naming both is refused and starts nothing, while the exact names alone start a job.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-start.html
    """
    agentcore = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")

    run_id = uuid.uuid4().hex[:14]
    log_group = f"/sim2real/batch-src-{run_id}/traces"
    logs.create_log_group(logGroupName=log_group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_gone_ok(lambda: logs.delete_log_group(logGroupName=log_group),
                            "ResourceNotFoundException"))
    names_only = {"serviceNames": ["sim2real_evaluated.DEFAULT"], "logGroupNames": [log_group]}

    good = f"sim2real_names_{run_id}"
    job = agentcore.start_batch_evaluation(
        batchEvaluationName=good, dataSourceConfig={"cloudWatchLogs": names_only},
        evaluators=[{"evaluatorId": "Builtin.Correctness"}], tags={"sim2real": CHECK})
    job_id = job["batchEvaluationId"]
    ctx.on_cleanup(_gone_ok(lambda: _retire(agentcore, job_id), "ResourceNotFoundException"))
    echoed = agentcore.get_batch_evaluation(batchEvaluationId=job_id)["dataSourceConfig"]
    assert echoed["cloudWatchLogs"].get("logGroupNames") == [log_group], (
        f"the job started from exact names reads back {echoed!r}")
    assert not echoed["cloudWatchLogs"].get("logGroupNamePrefixes"), (
        f"the job started from exact names reads back prefixes: {echoed!r}")

    bad = f"sim2real_both_{run_id}"
    both = dict(names_only, logGroupNamePrefixes=[f"/sim2real/batch-src-{run_id}/"])
    got = _rejected(lambda: agentcore.start_batch_evaluation(
        batchEvaluationName=bad, dataSourceConfig={"cloudWatchLogs": both},
        evaluators=[{"evaluatorId": "Builtin.Correctness"}], tags={"sim2real": CHECK}))
    assert got == ("ValidationException", _EXCLUSIVE), (
        f"a source with both log group names and prefixes was answered {got!r}")

    present = _listed_names(agentcore)
    assert good in present, "ListBatchEvaluations does not show the job started from exact names"
    assert bad not in present, "ListBatchEvaluations shows a job for the refused request"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
