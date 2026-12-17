"""start-batch-evaluation-names-beside-prefixes-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-batch-evaluation-names-beside-prefixes-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore", "logs"]

_DONE = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED")
_BOTH = (
    "ValidationException",
    "cloudWatchLogs must have exactly one of logGroupNames or logGroupNamePrefixes, not both",
)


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


def _settle_and_delete(agc, job_id: str, budget_s: float = 40.0) -> None:
    """Wait for the job to stop running, then delete it."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = agc.get_batch_evaluation(batchEvaluationId=job_id)["status"]
            if status in _DONE:
                agc.delete_batch_evaluation(batchEvaluationId=job_id)
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the batch evaluation stayed {status!r} for {budget_s:.0f}s")
        time.sleep(2.0)


def _start(ctx, agc, **request) -> dict:
    """StartBatchEvaluation whose job, when one is made, is deleted at the end."""
    made = agc.start_batch_evaluation(clientToken=uuid.uuid4().hex + uuid.uuid4().hex[:6],
                                      tags={"sim2real": CHECK}, **request)
    ctx.on_cleanup(lambda j=made["batchEvaluationId"]: _settle_and_delete(agc, j))
    return made


def _refusal(ctx, agc, **request) -> tuple[str, str]:
    """(code, message) StartBatchEvaluation answers with; an accepted request fails the check."""
    try:
        made = _start(ctx, agc, **request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted as job status {made['status']!r}")


def _listed_names(agc) -> set[str]:
    """Every batch evaluation name ListBatchEvaluations returns, across pages."""
    names = set()
    for page in agc.get_paginator("list_batch_evaluations").paginate():
        names.update(b["batchEvaluationName"] for b in page["batchEvaluations"])
    return names


def _listed_once_present(agc, name: str, budget_s: float) -> set[str]:
    """All listed names, read until ``name`` is among them; raise if it never is."""
    deadline = time.monotonic() + budget_s
    while True:
        names = _listed_names(agc)
        if name in names:
            return names
        if time.monotonic() > deadline:
            raise AssertionError(f"the control job was not listed within {budget_s:.0f}s")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudWatch Logs session source naming log groups both exactly and by prefix is refused and
    starts no job, while the same source by prefix alone starts one that runs to COMPLETED."""
    agc = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")

    group = ctx.unique_name("/sim2real-xsvc/agc-src-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    service = ctx.unique_name("sim2real-agent-")
    stem = ctx.unique_name("sim2real_src_").replace("-", "_")[:44]
    evaluators = [{"evaluatorId": "Builtin.Helpfulness"}]

    control = _start(ctx, agc, batchEvaluationName=f"{stem}_ok", evaluators=evaluators,
                     dataSourceConfig={"cloudWatchLogs": {"serviceNames": [service],
                                                          "logGroupNamePrefixes": [group]}})

    got = _refusal(ctx, agc, batchEvaluationName=f"{stem}_no", evaluators=evaluators,
                   dataSourceConfig={"cloudWatchLogs": {"serviceNames": [service],
                                                        "logGroupNames": [group],
                                                        "logGroupNamePrefixes": [group]}})
    assert got == _BOTH, f"naming groups exactly and by prefix answered {got!r}, not {_BOTH!r}"

    deadline = time.monotonic() + 180.0
    while True:
        job = agc.get_batch_evaluation(batchEvaluationId=control["batchEvaluationId"])
        if job["status"] in _DONE:
            break
        assert time.monotonic() < deadline, f"the control job stayed {job['status']!r} for 180s"
        time.sleep(2.0)
    assert job["status"] == "COMPLETED", f"the control job ended {job['status']!r}, not 'COMPLETED'"
    source = job["dataSourceConfig"]["cloudWatchLogs"]
    assert (source["logGroupNamePrefixes"], source.get("logGroupNames", [])) == ([group], []), (
        f"the control job reads back prefixes {source.get('logGroupNamePrefixes')!r} and "
        f"{len(source.get('logGroupNames', []))} exact names, not the one prefix it was started with"
    )
    names = _listed_once_present(agc, f"{stem}_ok", 60.0)
    assert f"{stem}_no" not in names, "the refused request is listed beside the control job"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
