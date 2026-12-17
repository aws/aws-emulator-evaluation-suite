"""batch-evaluation-cloudwatch-time-range-kept-through-completion."""
from __future__ import annotations

import datetime
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluation-cloudwatch-time-range-kept-through-completion"
GROUP = "evaluations"
SERVICES = ["bedrock-agentcore"]

_JOB_ID = re.compile(r"[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}")

_SETTLED = {"COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED"}
_GONE_TEXT = (
    "Failed to retrieve the resource because it doesn't exist. "
    "Retry the request with a different resource identifier."
)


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


@tags(
    "axis:happy-path",
    "cap:c1",
    "cap:c4",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A CloudWatch Logs batch evaluation narrowed by filterConfig.timeRange runs to COMPLETED over
    an empty window and still reports the exact startTime and endTime it was given.
    """
    agentcore = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")

    group = ctx.unique_name("/sim2real/agent-traces-window-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group), "ResourceNotFoundException"))
    start, end = _window_inside(logs, group)

    job_name = ("w" + "".join(c for c in ctx.unique_name("sim2realwindow") if c.isalnum()))[:48]
    started = agentcore.start_batch_evaluation(
        batchEvaluationName=job_name,
        evaluators=[{"evaluatorId": "Builtin.Helpfulness"}],
        dataSourceConfig={
            "cloudWatchLogs": {
                "serviceNames": ["sim2real-window-agent"],
                "logGroupNames": [group],
                "filterConfig": {"timeRange": {"startTime": start, "endTime": end}},
            }
        },
        tags={"sim2real": CHECK},
    )
    job_id = started["batchEvaluationId"]
    assert _JOB_ID.fullmatch(job_id), f"StartBatchEvaluation returned id {job_id!r}"
    ctx.on_cleanup(lambda jid=job_id: _retire(agentcore, jid))
    assert started["status"] in ("PENDING", "IN_PROGRESS"), (
        f"StartBatchEvaluation answered status {started['status']!r}, expected PENDING or IN_PROGRESS"
    )

    job = _settle(agentcore, job_id, budget_s=min(180.0, ctx.time_left() - 60))
    assert job["status"] == "COMPLETED", (
        f"the windowed evaluation settled on {job['status']!r} with errors {job.get('errorDetails')!r}"
    )
    counts = job["evaluationResults"]
    assert counts["totalNumberOfSessions"] == 0, (
        f"an empty log group yielded {counts['totalNumberOfSessions']!r} sessions in the window"
    )
    source = job["dataSourceConfig"]["cloudWatchLogs"]
    assert source["logGroupNames"] == [group], (
        f"GetBatchEvaluation reports log groups {source['logGroupNames']!r}, expected the one created"
    )
    stored_range = source["filterConfig"]["timeRange"]
    assert (stored_range["startTime"], stored_range["endTime"]) == (start, end), (
        f"GetBatchEvaluation reports window {stored_range['startTime'].isoformat()} .. "
        f"{stored_range['endTime'].isoformat()}, expected {start.isoformat()} .. {end.isoformat()}"
    )

    agentcore.delete_batch_evaluation(batchEvaluationId=job_id)
    after = _refusal(lambda: agentcore.get_batch_evaluation(batchEvaluationId=job_id))
    assert after == ("ResourceNotFoundException", _GONE_TEXT), (
        f"GetBatchEvaluation of the deleted job answered {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
