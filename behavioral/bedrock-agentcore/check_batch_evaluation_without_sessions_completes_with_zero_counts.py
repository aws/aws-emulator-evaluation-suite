"""batch-evaluation-without-sessions-completes-with-zero-counts."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluation-without-sessions-completes-with-zero-counts"
GROUP = "server-side"
SERVICES = ["bedrock-agentcore"]

_SETTLED = {"COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED"}
_GONE = (
    "ResourceNotFoundException",
    "Failed to retrieve the resource because it doesn't exist. "
    "Retry the request with a different resource identifier.",
)


def _drop_log_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_evaluation(client, evaluation_id: str) -> None:
    try:
        client.delete_batch_evaluation(batchEvaluationId=evaluation_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _settle(client, evaluation_id: str, budget_s: float = 300.0) -> dict:
    """GetBatchEvaluation until the job reaches a settled status; raise when the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        job = client.get_batch_evaluation(batchEvaluationId=evaluation_id)
        if job["status"] in _SETTLED:
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"batch evaluation still {job['status']!r} after {budget_s}s")
        time.sleep(2)


def _read_after_delete(client, evaluation_id: str, budget_s: float = 120.0) -> tuple:
    """(code, message) once GetBatchEvaluation refuses the deleted job; raise if it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            job = client.get_batch_evaluation(batchEvaluationId=evaluation_id)
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the deleted batch evaluation still reads as {job['status']!r} after {budget_s}s"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch evaluation over a log group holding no agent sessions completes with its evaluators
    listed and every session count at zero; deleting it makes it unreadable.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-start.html
    """
    client = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")

    group = ctx.unique_name("/sim2real/agentcore-eval-empty")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _drop_log_group(logs, g))

    evaluators = ["Builtin.Helpfulness", "Builtin.Correctness"]
    name = "".join(c for c in ctx.unique_name("simrealEmptyEval") if c.isalnum())[:48]
    started = client.start_batch_evaluation(
        batchEvaluationName=name,
        evaluators=[{"evaluatorId": e} for e in evaluators],
        dataSourceConfig={"cloudWatchLogs": {
            "serviceNames": ["sim2real-quiet-agent"], "logGroupNames": [group]}},
        tags={"sim2real": CHECK},
    )
    evaluation_id = started["batchEvaluationId"]
    ctx.on_cleanup(lambda e=evaluation_id: _drop_evaluation(client, e))

    job = _settle(client, evaluation_id)
    assert job["status"] == "COMPLETED", (
        f"an evaluation with nothing to score settled as {job['status']!r}, expected COMPLETED"
    )
    assert [e["evaluatorId"] for e in job["evaluators"]] == evaluators, (
        f"GetBatchEvaluation listed evaluators {job['evaluators']!r}, expected {evaluators!r}"
    )
    results = job["evaluationResults"]
    counts = {k: results.get(k) for k in (
        "totalNumberOfSessions", "numberOfSessionsCompleted", "numberOfSessionsInProgress",
        "numberOfSessionsFailed", "numberOfSessionsIgnored")}
    assert counts == dict.fromkeys(counts, 0), f"session counts were {counts!r}, expected all 0"

    client.delete_batch_evaluation(batchEvaluationId=evaluation_id)
    got = _read_after_delete(client, evaluation_id)
    assert got == _GONE, f"reading the deleted batch evaluation answered {got!r}, expected {_GONE!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
