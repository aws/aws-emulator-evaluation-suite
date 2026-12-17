"""start-batch-evaluation-session-ids-over-500-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-batch-evaluation-session-ids-over-500-rejected"
GROUP = "limits"
SERVICES = ["bedrock-agentcore"]

_LIMIT = 500
_DONE = {"COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED"}
# A stopped job filtering on hundreds of sessions takes minutes to leave STOPPING.
_STOP_WAIT_S = 600


def _job_name(ctx, stem: str) -> str:
    """A batch evaluation name: a letter first, then letters, digits and underscores only."""
    raw = ctx.unique_name(f"sim2real_{stem}_")
    return "".join(ch if ch.isalnum() else "_" for ch in raw)[:48]


def _refused(call):
    """(code, message) of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted instead of refused: {answer!r}")


def _halt(agentcore, job_id: str, budget_s: float) -> dict:
    """Stop the job unless it already finished, then GetBatchEvaluation once it has."""
    try:
        agentcore.stop_batch_evaluation(batchEvaluationId=job_id)
    except ClientError as exc:
        # ConflictException: the job reached a finished status before the stop.
        if exc.response["Error"]["Code"] != "ConflictException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        job = agentcore.get_batch_evaluation(batchEvaluationId=job_id)
        if job["status"] in _DONE:
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {job['status']!r} {budget_s:.0f}s after the stop")
        time.sleep(2)


def _discard_job(agentcore, job_id: str) -> None:
    try:
        _halt(agentcore, job_id, 300)
        agentcore.delete_batch_evaluation(batchEvaluationId=job_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _drop_log_group(logs, agentcore, name: str, jobs: list) -> None:
    """Delete the trace log group only once no job reading it is left."""
    for job_id in jobs:
        try:
            agentcore.get_batch_evaluation(batchEvaluationId=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                continue
            raise
        raise AssertionError(f"a job still reads log group {name!r}; it was not deleted")
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _job_names(agentcore) -> set:
    names, token = set(), None
    for _ in range(40):
        page = agentcore.list_batch_evaluations(**({"nextToken": token} if token else {}))
        names.update(j["batchEvaluationName"] for j in page["batchEvaluations"])
        token = page.get("nextToken")
        if not token:
            return names
    raise AssertionError("ListBatchEvaluations still paging after 40 pages")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A batch evaluation filters on at most 500 session ids: 501 are refused and start no job,
    while exactly 500 start a job that keeps every id in its stored session filter.
    """
    agentcore = ctx.client("bedrock-agentcore")
    unchecked = ctx.client("bedrock-agentcore", config=Config(parameter_validation=False))
    logs = ctx.client("logs")

    jobs: list = []
    group = ctx.unique_name("/sim2real/agentcore-session-filter-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _drop_log_group(logs, agentcore, g, jobs))

    ids = [f"s2r-filter-session-{n:04d}" for n in range(_LIMIT + 1)]

    def source(session_ids):
        return {
            "cloudWatchLogs": {
                "serviceNames": ["s2r-filter-agent.DEFAULT"],
                "logGroupNames": [group],
                "filterConfig": {"sessionIds": session_ids},
            }
        }

    over_name = _job_name(ctx, "ids_over")
    got = _refused(
        lambda: unchecked.start_batch_evaluation(
            batchEvaluationName=over_name,
            evaluators=[{"evaluatorId": "Builtin.Helpfulness"}],
            dataSourceConfig=source(ids),
            tags={"sim2real": CHECK},
        )
    )
    want = (
        "ValidationException",
        "1 validation error detected: Value at 'dataSourceConfig.cloudWatchLogs.filterConfig.sessionIds' "
        f"failed to satisfy constraint: Member must have length less than or equal to {_LIMIT}",
    )
    assert got == want, f"{_LIMIT + 1} session ids: expected {want!r}, got {got!r}"

    at_name = _job_name(ctx, "ids_at")
    started = agentcore.start_batch_evaluation(
        batchEvaluationName=at_name,
        evaluators=[{"evaluatorId": "Builtin.Helpfulness"}],
        dataSourceConfig=source(ids[:_LIMIT]),
        tags={"sim2real": CHECK},
    )
    job_id = started["batchEvaluationId"]
    jobs.append(job_id)
    ctx.on_cleanup(lambda j=job_id: _discard_job(agentcore, j))
    assert started["batchEvaluationName"] == at_name, (
        f"started job is named {started['batchEvaluationName']!r}, expected {at_name!r}"
    )

    names = _job_names(agentcore)
    assert at_name in names, f"the accepted job {at_name!r} is missing from ListBatchEvaluations"
    assert over_name not in names, f"the refused request left a job named {over_name!r}"

    budget = min(_STOP_WAIT_S, max(30.0, (ctx.time_left() or _STOP_WAIT_S) - 120))
    job = _halt(agentcore, job_id, budget)
    stored = job["dataSourceConfig"]["cloudWatchLogs"]["filterConfig"]["sessionIds"]
    assert stored == ids[:_LIMIT], (
        f"stored filter holds {len(stored)} ids (first {stored[:2]!r}), expected the {_LIMIT} sent in order"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
