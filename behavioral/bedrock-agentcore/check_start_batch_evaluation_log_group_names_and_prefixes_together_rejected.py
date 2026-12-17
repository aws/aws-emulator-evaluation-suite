"""start-batch-evaluation-log-group-names-and-prefixes-together-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-batch-evaluation-log-group-names-and-prefixes-together-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore"]

_FINISHED = frozenset({"COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED"})
_GONE = "ResourceNotFoundException"
_EXPECTED = "cloudWatchLogs must have exactly one of logGroupNames or logGroupNamePrefixes, not both"


def _settle(agc, job_id: str, limit_s: float) -> dict:
    """Read the job until it reports a finished status; raise when ``limit_s`` runs out."""
    end = time.monotonic() + limit_s
    pause = 1.0
    while True:
        job = agc.get_batch_evaluation(batchEvaluationId=job_id)
        if job["status"] in _FINISHED:
            return job
        if time.monotonic() > end:
            raise AssertionError(f"job still {job['status']!r} after {limit_s:.0f}s")
        time.sleep(pause)
        pause = min(2.0, pause * 1.5)


def _halt(agc, job_id: str, limit_s: float) -> dict:
    """Stop the job unless it already finished, and return it once finished."""
    try:
        agc.stop_batch_evaluation(batchEvaluationId=job_id)
    except ClientError as exc:
        # A job that finished on its own refuses the stop; the read below proves which happened.
        if exc.response["Error"]["Code"] != "ConflictException":
            raise
        job = agc.get_batch_evaluation(batchEvaluationId=job_id)
        if job["status"] not in _FINISHED:
            raise
    return _settle(agc, job_id, limit_s)


def _discard(agc, job_id: str) -> None:
    """Finish the job, delete it and wait until a read no longer finds it."""
    end = time.monotonic() + 25.0
    try:
        _halt(agc, job_id, 30.0)
        agc.delete_batch_evaluation(batchEvaluationId=job_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _GONE:
            raise
    while True:
        try:
            agc.get_batch_evaluation(batchEvaluationId=job_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == _GONE:
                return
            raise
        if time.monotonic() > end:
            raise AssertionError("deleted batch evaluation still readable after its wait")
        time.sleep(2.0)


def _ids_named(agc, name: str) -> set:
    """Ids of every listed batch evaluation called ``name``, across all pages."""
    found, token = set(), None
    while True:
        args = {"maxResults": 100}
        if token:
            args["nextToken"] = token
        page = agc.list_batch_evaluations(**args)
        found |= {j["batchEvaluationId"] for j in page["batchEvaluations"] if j["batchEvaluationName"] == name}
        token = page.get("nextToken")
        if not token:
            return found


def _refusal(ctx, agc, request: dict) -> tuple:
    """The (code, message) a start of ``request`` is refused with; an accepted start raises."""
    try:
        answer = agc.start_batch_evaluation(**request)
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    extra = answer["batchEvaluationId"]
    ctx.on_cleanup(lambda: _discard(agc, extra))
    raise AssertionError(f"the start was accepted and answered with status {answer['status']!r}")


def _absorb_gone(undo) -> None:
    try:
        undo()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != _GONE:
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A StartBatchEvaluation source naming both exact log groups and log group prefixes is refused
    with ValidationException and starts no job, while the same source with exact names alone starts one.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-start.html
    """
    agc = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")

    traces = ctx.unique_name("/sim2real/behav-agc-source-both-")
    logs.create_log_group(logGroupName=traces, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _absorb_gone(lambda: logs.delete_log_group(logGroupName=traces)))
    service = ctx.unique_name("sim2real-kiosk-")
    name = ctx.unique_name("sim2real_source_both_")

    def request(source: dict) -> dict:
        return {
            "batchEvaluationName": name,
            "evaluators": [{"evaluatorId": "Builtin.Helpfulness"}],
            "dataSourceConfig": {"cloudWatchLogs": source},
            "clientToken": str(uuid.uuid4()),
            "tags": {"sim2real": CHECK},
        }

    refused = _refusal(ctx, agc, request({"serviceNames": [service], "logGroupNames": [traces], "logGroupNamePrefixes": [traces]}))
    assert refused == ("ValidationException", _EXPECTED), f"the source was answered with {refused!r}"
    assert _ids_named(agc, name) == set(), "the refused start left a job listed under its name"

    accepted = agc.start_batch_evaluation(**request({"serviceNames": [service], "logGroupNames": [traces]}))
    job_id = accepted["batchEvaluationId"]
    ctx.on_cleanup(lambda: _discard(agc, job_id))
    job = _settle(agc, job_id, 240.0)
    assert job["batchEvaluationName"] == name, (
        f"the accepted job reads back as {job['batchEvaluationName']!r}, expected {name!r}"
    )
    assert job["dataSourceConfig"]["cloudWatchLogs"]["logGroupNames"] == [traces], (
        "the accepted job does not read back the exact log group it was given"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
