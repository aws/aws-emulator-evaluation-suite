"""start-batch-evaluation-session-trace-pairs-over-500-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-batch-evaluation-session-trace-pairs-over-500-rejected"
GROUP = "limits"
SERVICES = ["bedrock-agentcore"]

_MAX_PAIRS = 500
_FINISHED = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED")
# Leaving STOPPING takes minutes for a job that names hundreds of sessions.
_SETTLE_WAIT_S = 600


def _pairs(count: int) -> list:
    """``count`` session/trace pairs, each naming one 32-hex-digit trace id."""
    return [
        {"sessionId": f"s2r-pair-session-{n:04d}", "traceIds": [f"{n + 1:032x}"]}
        for n in range(count)
    ]


def _evaluation_name(ctx, label: str) -> str:
    text = ctx.unique_name(f"sim2real_{label}_").replace("-", "_")
    return "".join(c for c in text if c.isalnum() or c == "_")[:48]


def _rejection(call):
    """The (code, message) a refused call raises; a call that succeeds raises AssertionError."""
    try:
        reply = call()
    except ClientError as err:
        return err.response["Error"]["Code"], err.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {reply!r}")


def _stop_and_settle(agentcore, job_id: str, budget_s: float) -> dict:
    try:
        agentcore.stop_batch_evaluation(batchEvaluationId=job_id)
    except ClientError as err:
        # ConflictException answers a stop on a job that already finished.
        if err.response["Error"]["Code"] != "ConflictException":
            raise
    limit = time.monotonic() + budget_s
    while True:
        current = agentcore.get_batch_evaluation(batchEvaluationId=job_id)
        if current["status"] in _FINISHED:
            return current
        if time.monotonic() > limit:
            raise AssertionError(f"job is {current['status']!r} {budget_s:.0f}s after StopBatchEvaluation")
        time.sleep(2)


def _remove_job(agentcore, job_id: str) -> None:
    try:
        _stop_and_settle(agentcore, job_id, 300)
        agentcore.delete_batch_evaluation(batchEvaluationId=job_id)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _remove_group(logs, agentcore, group: str, readers: list) -> None:
    """Delete the log group, refusing while a job that reads it still exists."""
    for job_id in readers:
        try:
            agentcore.get_batch_evaluation(batchEvaluationId=job_id)
        except ClientError as err:
            if err.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        else:
            raise AssertionError(f"log group {group!r} kept: a job reading it still exists")
    try:
        logs.delete_log_group(logGroupName=group)
    except ClientError as err:
        if err.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _listed(agentcore) -> set:
    seen, kwargs = set(), {}
    for _ in range(40):
        page = agentcore.list_batch_evaluations(**kwargs)
        seen |= {item["batchEvaluationName"] for item in page["batchEvaluations"]}
        if not page.get("nextToken"):
            return seen
        kwargs = {"nextToken": page["nextToken"]}
    raise AssertionError("ListBatchEvaluations returned a nextToken on 40 pages in a row")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A batch evaluation narrows to at most 500 session/trace pairs: 501 pairs are refused and
    start nothing, while 500 pairs start a job whose stored filter holds each pair as sent.
    """
    agentcore = ctx.client("bedrock-agentcore")
    lax = ctx.client("bedrock-agentcore", config=Config(parameter_validation=False))
    logs = ctx.client("logs")

    readers: list = []
    group = ctx.unique_name("/sim2real/agentcore-trace-pairs-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _remove_group(logs, agentcore, g, readers))

    def start(client, name, pairs):
        return client.start_batch_evaluation(
            batchEvaluationName=name,
            evaluators=[{"evaluatorId": "Builtin.Helpfulness"}],
            dataSourceConfig={
                "cloudWatchLogs": {
                    "serviceNames": ["s2r-pairs-agent.DEFAULT"],
                    "logGroupNames": [group],
                    "filterConfig": {"sessionTraceIds": pairs},
                }
            },
            tags={"sim2real": CHECK},
        )

    too_many = _evaluation_name(ctx, "pairs_over")
    code_msg = _rejection(lambda: start(lax, too_many, _pairs(_MAX_PAIRS + 1)))
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'dataSourceConfig.cloudWatchLogs.filterConfig.sessionTraceIds' "
        f"failed to satisfy constraint: Member must have length less than or equal to {_MAX_PAIRS}",
    )
    assert code_msg == expected, f"{_MAX_PAIRS + 1} pairs: expected {expected!r}, got {code_msg!r}"

    at_limit = _evaluation_name(ctx, "pairs_at")
    sent = _pairs(_MAX_PAIRS)
    reply = start(agentcore, at_limit, sent)
    job_id = reply["batchEvaluationId"]
    readers.append(job_id)
    ctx.on_cleanup(lambda j=job_id: _remove_job(agentcore, j))

    listed = _listed(agentcore)
    assert at_limit in listed, f"the job started with {_MAX_PAIRS} pairs is not listed"
    assert too_many not in listed, f"the refused request with {_MAX_PAIRS + 1} pairs left a job"

    wait = min(_SETTLE_WAIT_S, max(30.0, (ctx.time_left() or _SETTLE_WAIT_S) - 120))
    final = _stop_and_settle(agentcore, job_id, wait)
    kept = final["dataSourceConfig"]["cloudWatchLogs"]["filterConfig"]["sessionTraceIds"]
    assert kept == sent, (
        f"stored filter holds {len(kept)} pairs (first {kept[:1]!r}); expected the {_MAX_PAIRS} sent"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
