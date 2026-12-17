"""start-batch-evaluation-eleven-evaluators-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-batch-evaluation-eleven-evaluators-rejected"
GROUP = "limits"
SERVICES = ["bedrock-agentcore"]

_BUILTINS = [
    "Builtin.Helpfulness", "Builtin.Correctness", "Builtin.Faithfulness", "Builtin.Harmfulness",
    "Builtin.Stereotyping", "Builtin.Refusal", "Builtin.Coherence", "Builtin.Conciseness",
    "Builtin.ResponseRelevance", "Builtin.InstructionFollowing", "Builtin.GoalSuccessRate",
]
_DONE = {"COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED"}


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


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; a call that succeeds raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _job_name(ctx, stem: str) -> str:
    return ctx.unique_name(stem).replace("-", "_")[:48]


def _names(agc) -> set:
    seen, token = set(), None
    while True:
        kwargs = {"maxResults": 50}
        if token:
            kwargs["nextToken"] = token
        page = agc.list_batch_evaluations(**kwargs)
        seen.update(j["batchEvaluationName"] for j in page["batchEvaluations"])
        token = page.get("nextToken")
        if not token:
            return seen


def _finish_and_delete(agc, job_id: str, budget_s: float = 120.0) -> None:
    """Stop the job if it still runs, wait for a final status, then delete it."""
    try:
        agc.stop_batch_evaluation(batchEvaluationId=job_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ConflictException", "ResourceNotFoundException"):
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = agc.get_batch_evaluation(batchEvaluationId=job_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status in _DONE:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"batch evaluation still {status!r} after {budget_s:.0f}s")
        time.sleep(2)
    _teardown(lambda: agc.delete_batch_evaluation(batchEvaluationId=job_id),
              "ResourceNotFoundException")()


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch evaluation names at most 10 evaluators: eleven are refused and no job by that name
    exists, while the same source with ten evaluators starts a job that lists under its name.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-start.html
    """
    agc = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")

    group = ctx.unique_name("/sim2real/agc-eval-limit-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    source = {"cloudWatchLogs": {"serviceNames": [ctx.unique_name("sim2real-agent-")],
                                 "logGroupNames": [group]}}

    over_name = _job_name(ctx, "sim2real_over_")
    code, message = _refused(lambda: agc.start_batch_evaluation(
        batchEvaluationName=over_name, dataSourceConfig=source,
        evaluators=[{"evaluatorId": e} for e in _BUILTINS], clientToken=str(uuid.uuid4()),
        tags={"sim2real": CHECK},
    ))
    assert code == "ValidationException", f"eleven evaluators were refused with {code!r}: {message!r}"
    assert message == (
        "1 validation error detected: Value at 'evaluators' failed to satisfy constraint: "
        "Member must have length less than or equal to 10"
    ), f"eleven evaluators were refused with message {message!r}"

    ok_name = _job_name(ctx, "sim2real_ten_")
    started = agc.start_batch_evaluation(
        batchEvaluationName=ok_name, dataSourceConfig=source,
        evaluators=[{"evaluatorId": e} for e in _BUILTINS[:10]], clientToken=str(uuid.uuid4()),
        tags={"sim2real": CHECK},
    )
    job_id = started["batchEvaluationId"]
    ctx.on_cleanup(lambda: _finish_and_delete(agc, job_id))
    assert re.fullmatch(re.escape(ok_name) + r"-[a-zA-Z0-9]{10}", job_id), (
        f"the job id is not its name followed by a 10-character suffix: {len(job_id)} characters"
    )
    assert started["batchEvaluationName"] == ok_name, (
        f"the ten-evaluator job echoed name {started['batchEvaluationName']!r}, not {ok_name!r}"
    )

    read = agc.get_batch_evaluation(batchEvaluationId=job_id)
    got = [e["evaluatorId"] for e in read["evaluators"]]
    assert got == _BUILTINS[:10], f"the accepted job reads back evaluators {got!r}"

    deadline = time.monotonic() + 60
    names = _names(agc)
    while ok_name not in names and time.monotonic() < deadline:
        time.sleep(2)
        names = _names(agc)
    assert ok_name in names, "the ten-evaluator job never appeared in ListBatchEvaluations"
    assert over_name not in names, "the refused eleven-evaluator request still left a job behind"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
