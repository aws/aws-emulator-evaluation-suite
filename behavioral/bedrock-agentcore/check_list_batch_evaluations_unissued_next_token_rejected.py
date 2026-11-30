"""list-batch-evaluations-unissued-next-token-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-batch-evaluations-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore"]

# A token of a plausible shape that no ListBatchEvaluations call ever handed out.
_FORGED_TOKEN = "c2ltMnJlYWwtbmV2ZXItaXNzdWVkLXRva2Vu"
# The shape the model declares for a batch evaluation id.
_BATCH_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9_-]{0,99}-[a-zA-Z0-9]{10}")
_SETTLED = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED")


def _refusal(fn):
    """The (code, message) ``fn`` is refused with; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _settle(agentcore, batch_id: str) -> str:
    """Poll GetBatchEvaluation until the job reports a settled status, and return it."""
    deadline = time.monotonic() + 180
    status = None
    while time.monotonic() < deadline:
        status = agentcore.get_batch_evaluation(batchEvaluationId=batch_id)["status"]
        if status in _SETTLED:
            return status
        time.sleep(2)
    raise AssertionError(f"batch evaluation {batch_id} was still {status!r} after 180 s")


def _halt(agentcore, batch_id: str) -> None:
    """Ask the job to stop; a job that already settled answers ConflictException."""
    try:
        agentcore.stop_batch_evaluation(batchEvaluationId=batch_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ConflictException":
            raise


def _discard(agentcore, batch_id: str) -> None:
    """Stop the job, wait until it has settled, delete it and wait until a read finds it gone."""
    try:
        _halt(agentcore, batch_id)
        _settle(agentcore, batch_id)
        agentcore.delete_batch_evaluation(batchEvaluationId=batch_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
        return
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            agentcore.get_batch_evaluation(batchEvaluationId=batch_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError(f"batch evaluation {batch_id} was still readable 120 s after its delete")


def _drop_log_group(logs, name: str) -> None:
    try:
        logs.delete_log_group(logGroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListBatchEvaluations refuses a nextToken it never issued with a validation error, while
    the token its own first page handed out continues the listing to the entry that page left out.
    """
    agentcore = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")

    log_group = ctx.unique_name("/sim2real/cursor-traces-")
    logs.create_log_group(logGroupName=log_group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_log_group(logs, log_group))

    started: list[str] = []
    for label in ("first", "second"):
        batch_id = agentcore.start_batch_evaluation(
            batchEvaluationName=f"sim2real_cursor_{label}_{uuid.uuid4().hex[:12]}",
            description="sim2real listing cursor",
            dataSourceConfig={
                "cloudWatchLogs": {
                    "serviceNames": ["sim2real-cursor-agent"],
                    "logGroupNames": [log_group],
                }
            },
            evaluators=[{"evaluatorId": "Builtin.Helpfulness"}],
            clientToken=uuid.uuid4().hex + uuid.uuid4().hex[:8],
            tags={"sim2real": CHECK},
        )["batchEvaluationId"]
        ctx.on_cleanup(lambda bid=batch_id: _discard(agentcore, bid))
        assert _BATCH_ID.fullmatch(batch_id), (
            f"StartBatchEvaluation returned an id of shape {batch_id!r}"
        )
        started.append(batch_id)
        _halt(agentcore, batch_id)

    for batch_id in started:
        status = _settle(agentcore, batch_id)
        assert status in ("STOPPED", "COMPLETED"), (
            f"a stopped batch evaluation settled in {status!r}, expected STOPPED or COMPLETED"
        )

    everything = [
        e["batchEvaluationId"]
        for e in agentcore.list_batch_evaluations(maxResults=100)["batchEvaluations"]
    ]
    absent = [b for b in started if b not in everything]
    assert not absent, f"{len(absent)} of the 2 started batch evaluations are missing from the listing"

    unpaged = [
        e["batchEvaluationId"]
        for e in agentcore.list_batch_evaluations(maxResults=2)["batchEvaluations"]
    ]
    assert len(unpaged) == 2, f"maxResults=2 over at least 2 entries returned {len(unpaged)}"

    first = agentcore.list_batch_evaluations(maxResults=1)
    head = [e["batchEvaluationId"] for e in first["batchEvaluations"]]
    issued = first.get("nextToken")
    assert issued, f"a first page of {len(head)} entry out of at least 2 carried no nextToken"

    got = _refusal(
        lambda: agentcore.list_batch_evaluations(maxResults=1, nextToken=_FORGED_TOKEN)
    )
    expected = (
        "ValidationException",
        "The provided nextToken is invalid. Use the nextToken value returned by a previous request.",
    )
    assert got == expected, (
        f"an unissued nextToken was refused with {got!r}, expected {expected!r}"
    )

    rest = agentcore.list_batch_evaluations(maxResults=1, nextToken=issued)
    tail = [e["batchEvaluationId"] for e in rest["batchEvaluations"]]
    assert head + tail == unpaged, (
        f"the issued token continued to {tail!r} after {head!r}; the unpaged listing begins "
        f"{unpaged!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
