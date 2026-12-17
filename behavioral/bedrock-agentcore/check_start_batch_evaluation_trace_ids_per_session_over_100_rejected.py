"""start-batch-evaluation-trace-ids-per-session-over-100-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-batch-evaluation-trace-ids-per-session-over-100-rejected"
GROUP = "limits"
SERVICES = ["bedrock-agentcore"]

_PER_SESSION = 100
_TERMINAL = frozenset({"COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED"})
_HALT_WAIT_S = 600


def _trace_ids(count: int, salt: int) -> list:
    """``count`` distinct trace ids of 32 hex digits."""
    return [f"{salt:08x}{n:024x}" for n in range(count)]


def _named(ctx, tag: str) -> str:
    """A unique name matching ^[a-zA-Z][a-zA-Z0-9_]{0,47}$."""
    return "".join(ch if ch.isalnum() else "_" for ch in ctx.unique_name(f"sim2real_{tag}_"))[:48]


def _expect_refusal(call):
    try:
        out = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"the call should have been refused but returned {out!r}")


def _finish(agentcore, job_id: str, budget_s: float) -> dict:
    """Ask the job to stop and wait for a terminal status; a finished job answers the stop with a conflict."""
    try:
        agentcore.stop_batch_evaluation(batchEvaluationId=job_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ConflictException":
            raise
    end = time.monotonic() + budget_s
    while True:
        state = agentcore.get_batch_evaluation(batchEvaluationId=job_id)
        if state["status"] in _TERMINAL:
            return state
        if time.monotonic() > end:
            raise AssertionError(f"job not terminal ({state['status']!r}) after {budget_s:.0f}s")
        time.sleep(2)


def _delete_job(agentcore, job_id: str) -> None:
    try:
        _finish(agentcore, job_id, 300)
        agentcore.delete_batch_evaluation(batchEvaluationId=job_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _delete_group_after_jobs(logs, agentcore, group: str, job_ids: list) -> None:
    live = []
    for job_id in job_ids:
        try:
            agentcore.get_batch_evaluation(batchEvaluationId=job_id)
            live.append(job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
    if live:
        raise AssertionError(f"{len(live)} job(s) still read {group!r}; the log group was kept")
    try:
        logs.delete_log_group(logGroupName=group)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _all_names(agentcore) -> set:
    found: set = set()
    token = None
    for _ in range(40):
        resp = agentcore.list_batch_evaluations(nextToken=token) if token else agentcore.list_batch_evaluations()
        found.update(e["batchEvaluationName"] for e in resp["batchEvaluations"])
        token = resp.get("nextToken")
        if token is None:
            return found
    raise AssertionError("ListBatchEvaluations kept paging past 40 pages")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """One session in a batch evaluation's trace filter names at most 100 trace ids: 101 are
    refused and start no job, while 100 start a job that stores all 100 for that session.
    """
    agentcore = ctx.client("bedrock-agentcore")
    unvalidated = ctx.client("bedrock-agentcore", config=Config(parameter_validation=False))
    logs = ctx.client("logs")

    job_ids: list = []
    group = ctx.unique_name("/sim2real/agentcore-trace-ids-")
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda g=group: _delete_group_after_jobs(logs, agentcore, g, job_ids))

    def request(name, traces):
        return {
            "batchEvaluationName": name,
            "evaluators": [{"evaluatorId": "Builtin.Helpfulness"}],
            "dataSourceConfig": {
                "cloudWatchLogs": {
                    "serviceNames": ["s2r-traces-agent.DEFAULT"],
                    "logGroupNames": [group],
                    "filterConfig": {
                        "sessionTraceIds": [{"sessionId": "s2r-traces-session", "traceIds": traces}]
                    },
                }
            },
            "tags": {"sim2real": CHECK},
        }

    over = _named(ctx, "traces_over")
    outcome = _expect_refusal(
        lambda: unvalidated.start_batch_evaluation(**request(over, _trace_ids(_PER_SESSION + 1, 7)))
    )
    expected = (
        "ValidationException",
        "1 validation error detected: Value at "
        "'dataSourceConfig.cloudWatchLogs.filterConfig.sessionTraceIds.1.member.traceIds' "
        f"failed to satisfy constraint: Member must have length less than or equal to {_PER_SESSION}",
    )
    assert outcome == expected, f"{_PER_SESSION + 1} trace ids: expected {expected!r}, got {outcome!r}"

    full = _named(ctx, "traces_at")
    traces = _trace_ids(_PER_SESSION, 7)
    created = agentcore.start_batch_evaluation(**request(full, traces))
    job_id = created["batchEvaluationId"]
    job_ids.append(job_id)
    ctx.on_cleanup(lambda j=job_id: _delete_job(agentcore, j))

    names = _all_names(agentcore)
    assert full in names, f"the job started with {_PER_SESSION} trace ids is missing from the listing"
    assert over not in names, f"the refused request with {_PER_SESSION + 1} trace ids left a job"

    budget = min(_HALT_WAIT_S, max(30.0, (ctx.time_left() or _HALT_WAIT_S) - 120))
    done = _finish(agentcore, job_id, budget)
    pairs = done["dataSourceConfig"]["cloudWatchLogs"]["filterConfig"]["sessionTraceIds"]
    assert len(pairs) == 1 and pairs[0]["sessionId"] == "s2r-traces-session", (
        f"stored filter should hold the one session sent, got {[p.get('sessionId') for p in pairs]!r}"
    )
    assert pairs[0]["traceIds"] == traces, (
        f"stored session holds {len(pairs[0]['traceIds'])} trace ids, expected the {_PER_SESSION} sent"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
