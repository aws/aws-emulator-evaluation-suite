"""start-batch-evaluation-session-metadata-over-500-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-batch-evaluation-session-metadata-over-500-rejected"
GROUP = "limits"
SERVICES = ["bedrock-agentcore"]

_LIMIT = 500
_SETTLED = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED")


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, expected a refusal: {answer!r}")


def _job_name(ctx, label: str) -> str:
    """A batch evaluation name: a letter first, then letters, digits and underscores only."""
    raw = ctx.unique_name(f"sim2real{label}")
    return "".join(ch for ch in raw if ch.isalnum() or ch == "_")[:48]


def _entries(count: int, run_id: str) -> list:
    return [
        {"sessionId": f"sess-{run_id}-{i:04d}", "testScenarioId": f"scenario-{i % 7}"}
        for i in range(count)
    ]


def _drop_log_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _retire_job(agentcore, job_id: str, budget_s: float = 120.0) -> None:
    """Stop the job if it still runs, then delete it once it has settled; raise if it never goes."""
    try:
        agentcore.stop_batch_evaluation(batchEvaluationId=job_id)
    except ClientError as exc:
        # A job that already settled answers ConflictException to a stop.
        if exc.response["Error"]["Code"] not in ("ConflictException", "ResourceNotFoundException"):
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = agentcore.get_batch_evaluation(batchEvaluationId=job_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status in _SETTLED:
            try:
                agentcore.delete_batch_evaluation(batchEvaluationId=job_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"batch evaluation still {status!r} after {budget_s}s; not deleted")
        time.sleep(2)


def _listed_names(agentcore) -> set:
    names, token = set(), None
    for _ in range(50):
        page = agentcore.list_batch_evaluations(**({"nextToken": token} if token else {}))
        names.update(item["batchEvaluationName"] for item in page.get("batchEvaluations", []))
        token = page.get("nextToken")
        if not token:
            return names
    raise AssertionError("ListBatchEvaluations still paging after 50 pages")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """StartBatchEvaluation takes exactly 500 sessionMetadata entries and refuses 501 with
    ValidationException, starting no job for the refused request.
    """
    agentcore = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")
    run_id = uuid.uuid4().hex[:8]

    group = ctx.unique_name("/sim2real/agentcore-batch-meta-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _drop_log_group(logs, g))

    def request(name: str, count: int) -> dict:
        return {
            "batchEvaluationName": name,
            "dataSourceConfig": {
                "cloudWatchLogs": {"serviceNames": ["sim2real.metadata"], "logGroupNames": [group]}
            },
            "evaluators": [{"evaluatorId": "Builtin.Correctness"}],
            "evaluationMetadata": {"sessionMetadata": _entries(count, run_id)},
            "tags": {"sim2real": CHECK},
        }

    at_limit = _job_name(ctx, "meta500")
    started = agentcore.start_batch_evaluation(**request(at_limit, _LIMIT))
    job_id = started["batchEvaluationId"]
    ctx.on_cleanup(lambda j=job_id: _retire_job(agentcore, j))
    assert isinstance(job_id, str) and re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_-]{0,99}-[a-zA-Z0-9]{10}", job_id), (
        f"StartBatchEvaluation returned batchEvaluationId {job_id!r}"
    )
    expected_arn = f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:batch-evaluate/{job_id}"
    assert started["batchEvaluationArn"] == expected_arn, (
        f"StartBatchEvaluation returned batchEvaluationArn {started['batchEvaluationArn']!r}, "
        f"expected {expected_arn!r}"
    )
    assert started["batchEvaluationName"] == at_limit, (
        f"the accepted job is named {started['batchEvaluationName']!r}, expected {at_limit!r}"
    )

    over_limit = _job_name(ctx, "meta501")
    code, message = _refusal(lambda: agentcore.start_batch_evaluation(**request(over_limit, _LIMIT + 1)))
    assert (code, message) == ("ValidationException", _EXPECTED_MESSAGE), (
        f"501 sessionMetadata entries answered {(code, message)!r}"
    )

    read = agentcore.get_batch_evaluation(batchEvaluationId=job_id)
    assert read["batchEvaluationName"] == at_limit, (
        f"GetBatchEvaluation of the accepted job read name {read['batchEvaluationName']!r}"
    )
    names = _listed_names(agentcore)
    assert at_limit in names, f"the accepted job {at_limit!r} is missing from ListBatchEvaluations"
    assert over_limit not in names, f"the refused job {over_limit!r} appears in ListBatchEvaluations"


_EXPECTED_MESSAGE = (
    "1 validation error detected: Value at 'evaluationMetadata.sessionMetadata' failed to "
    f"satisfy constraint: Member must have length less than or equal to {_LIMIT}"
)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
