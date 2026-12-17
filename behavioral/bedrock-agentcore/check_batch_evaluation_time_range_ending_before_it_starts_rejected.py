"""batch-evaluation-time-range-ending-before-it-starts-rejected."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluation-time-range-ending-before-it-starts-rejected"
GROUP = "evaluations"
SERVICES = ["bedrock-agentcore"]

_JOB_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}")

_SETTLED = {"COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED"}


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded and returned {result!r}")


def _retire(agentcore, job_id: str) -> None:
    """Stop the job if it still runs, then delete it once the service lets go of it."""
    try:
        agentcore.stop_batch_evaluation(batchEvaluationId=job_id)
    except ClientError as exc:
        # Stop is refused as a conflict once the job has settled on its own.
        if exc.response["Error"]["Code"] not in ("ConflictException", "ResourceNotFoundException"):
            raise
    for attempt in range(10):
        try:
            agentcore.delete_batch_evaluation(batchEvaluationId=job_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ConflictException":
                raise
        time.sleep(min(2 * (attempt + 1), 10))
    raise AssertionError(f"batch evaluation still refused deletion after 10 attempts: {job_id}")


def _settle(agentcore, job_id: str, budget_s: float) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        job = agentcore.get_batch_evaluation(batchEvaluationId=job_id)
        if job["status"] in _SETTLED:
            return job
        assert time.monotonic() < deadline, (
            f"batch evaluation still {job['status']!r} after {budget_s:.0f} s"
        )
        time.sleep(2)


def _window_inside(logs, group: str):
    """A two-second window that starts once the log group exists and has already ended."""
    created_ms = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"][0]["creationTime"]
    start = datetime.datetime.fromtimestamp(created_ms // 1000 + 1, datetime.timezone.utc)
    end = start + datetime.timedelta(seconds=2)
    # The window must lie in the past when the job reads it; wait for the clock to pass its end.
    for _ in range(10):
        if datetime.datetime.now(datetime.timezone.utc) > end:
            return start, end
        time.sleep(1)
    raise AssertionError(f"the clock never passed {end.isoformat()}")


def _names(agentcore) -> set:
    names, token = set(), None
    for _ in range(50):
        page = agentcore.list_batch_evaluations(maxResults=100, **({"nextToken": token} if token else {}))
        names.update(s["batchEvaluationName"] for s in page["batchEvaluations"])
        token = page.get("nextToken")
        if not token:
            return names
    raise AssertionError("ListBatchEvaluations kept paging past 50 pages")


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """StartBatchEvaluation refuses a filterConfig.timeRange whose endTime precedes its startTime
    and creates no job, while the same window in order starts one that completes.
    """
    agentcore = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")

    group = ctx.unique_name("/sim2real/agent-traces-reversed-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    start, end = _window_inside(logs, group)

    def _launch(name, first, last):
        return agentcore.start_batch_evaluation(
            batchEvaluationName=name,
            evaluators=[{"evaluatorId": "Builtin.Helpfulness"}],
            dataSourceConfig={
                "cloudWatchLogs": {
                    "serviceNames": ["sim2real-reversed-agent"],
                    "logGroupNames": [group],
                    "filterConfig": {"timeRange": {"startTime": first, "endTime": last}},
                }
            },
            tags={"sim2real": CHECK},
        )

    stem = "".join(c for c in ctx.unique_name("sim2realrev") if c.isalnum())[:40]
    reversed_name, ordered_name = "r" + stem + "back", "r" + stem + "fwd"

    def _reversed():
        accepted = _launch(reversed_name, end, start)
        # An accepted reversed window made a job; delete it before the refusal assert fails.
        ctx.on_cleanup(lambda jid=accepted["batchEvaluationId"]: _retire(agentcore, jid))
        return accepted

    refused = _refusal(_reversed)
    assert refused == ("ValidationException", "timeRange.startTime must be before timeRange.endTime"), (
        f"StartBatchEvaluation with endTime before startTime answered {refused!r}"
    )
    right_after = {n for n in _names(agentcore) if n.startswith("r" + stem)}
    assert right_after == set(), (
        f"right after the refusal ListBatchEvaluations shows {sorted(right_after)!r} under its name"
    )

    started = _launch(ordered_name, start, end)
    job_id = started["batchEvaluationId"]
    assert _JOB_ID.fullmatch(job_id), f"StartBatchEvaluation returned id {job_id!r}"
    ctx.on_cleanup(lambda jid=job_id: _retire(agentcore, jid))
    job = _settle(agentcore, job_id, budget_s=min(180.0, ctx.time_left() - 60))
    assert job["status"] == "COMPLETED", (
        f"the ordered window settled on {job['status']!r} with errors {job.get('errorDetails')!r}"
    )

    listed = {n for n in _names(agentcore) if n.startswith("r" + stem)}
    assert listed == {ordered_name}, (
        f"ListBatchEvaluations shows {sorted(listed)!r} under the shared name stem, "
        f"expected only the ordered window's job"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
