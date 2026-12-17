"""stop-batch-evaluation-after-it-completes-on-its-own-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stop-batch-evaluation-after-it-completes-on-its-own-rejected"
GROUP = "batch-evaluation"
SERVICES = ["bedrock-agentcore"]

_SETTLED = frozenset({"COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED"})
_CONFLICT = (
    "Failed to update the resource as a concurrent request modified the resource. "
    "Retry the request after the other request has completed."
)
_MISSING = (
    "Failed to retrieve the resource because it doesn't exist. "
    "Retry the request with a different resource identifier."
)


def _undo(action, *not_found: str):
    """A cleanup for ``action``; any error but the named not-found codes propagates."""

    def go() -> None:
        try:
            action()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return go


def _err(attempt):
    """``(code, message)`` from the ClientError ``attempt`` raises; success is a failure."""
    try:
        out = attempt()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to fail but returned {out!r}")


def _settle(agentcore, job_id: str, budget_s: float) -> dict:
    """Read the job until its status is final, without stopping it; raise past ``budget_s``."""
    deadline = time.monotonic() + budget_s
    while True:
        job = agentcore.get_batch_evaluation(batchEvaluationId=job_id)
        if job["status"] in _SETTLED:
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"the job still reads {job['status']!r} after {budget_s:.0f} s")
        time.sleep(2)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch evaluation stopped while pending ends STOPPED, but one that ran to COMPLETED by
    itself can no longer be stopped: StopBatchEvaluation answers ConflictException, the job stays
    COMPLETED, and it can still be deleted.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-manage.html
    """
    agentcore = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")

    token = uuid.uuid4().hex[:12]
    group = f"/sim2real/selfdone-{token}"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_undo(lambda: logs.delete_log_group(logGroupName=group),
                         "ResourceNotFoundException"))

    # Control: a job stopped while it is still pending accepts the stop and ends STOPPED.
    control = agentcore.start_batch_evaluation(
        batchEvaluationName=f"sim2real_halted_{token}",
        dataSourceConfig={"cloudWatchLogs": {"serviceNames": [f"sim2real_idle_{token}.DEFAULT"],
                                             "logGroupNames": [group]}},
        evaluators=[{"evaluatorId": "Builtin.Helpfulness"}], tags={"sim2real": CHECK})
    control_id = control["batchEvaluationId"]
    ctx.on_cleanup(_undo(lambda: agentcore.delete_batch_evaluation(batchEvaluationId=control_id),
                         "ResourceNotFoundException"))
    halted = agentcore.stop_batch_evaluation(batchEvaluationId=control_id)
    assert halted["batchEvaluationId"] == control_id, "the accepted stop named a different job"
    halted_end = _settle(agentcore, control_id, min(240.0, ctx.time_left() - 60))
    assert halted_end["status"] == "STOPPED", (
        f"the job stopped while pending settled in {halted_end['status']!r}, expected 'STOPPED'")

    # A source with no spans leaves the job nothing to evaluate, so it finishes promptly.
    started = agentcore.start_batch_evaluation(
        batchEvaluationName=f"sim2real_selfdone_{token}",
        dataSourceConfig={"cloudWatchLogs": {"serviceNames": [f"sim2real_idle_{token}.DEFAULT"],
                                             "logGroupNames": [group]}},
        evaluators=[{"evaluatorId": "Builtin.Helpfulness"}], tags={"sim2real": CHECK})
    job_id = started["batchEvaluationId"]
    ctx.on_cleanup(_undo(lambda: agentcore.delete_batch_evaluation(batchEvaluationId=job_id),
                         "ResourceNotFoundException"))

    finished = _settle(agentcore, job_id, min(240.0, ctx.time_left() - 60))
    assert finished["status"] == "COMPLETED", (
        f"the job with nothing to evaluate settled in {finished['status']!r}, expected 'COMPLETED'")

    assert _err(lambda: agentcore.stop_batch_evaluation(batchEvaluationId=job_id)) == (
        "ConflictException", _CONFLICT), "StopBatchEvaluation on a COMPLETED job was not a conflict"

    after = agentcore.get_batch_evaluation(batchEvaluationId=job_id)
    assert after["status"] == "COMPLETED", (
        f"the refused stop moved the job to {after['status']!r}")

    agentcore.delete_batch_evaluation(batchEvaluationId=job_id)
    deadline = time.monotonic() + 60
    while True:
        try:
            agentcore.get_batch_evaluation(batchEvaluationId=job_id)
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message"))
            break
        assert time.monotonic() < deadline, "the deleted job still reads back after 60 s"
        time.sleep(2)
    assert got == ("ResourceNotFoundException", _MISSING), f"the deleted job reads as {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
