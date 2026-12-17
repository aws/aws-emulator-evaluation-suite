"""start-batch-evaluation-client-token-reused-with-other-parameters-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-batch-evaluation-client-token-reused-with-other-parameters-rejected"
GROUP = "idempotency"
SERVICES = ["bedrock-agentcore"]

_FINISHED = frozenset({"COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED"})
_GONE = "ResourceNotFoundException"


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


def _listed(agc, name: str, want: set, limit_s: float) -> set:
    """List until every id in ``want`` is listed under ``name``; return what is listed then."""
    end = time.monotonic() + limit_s
    while True:
        seen = _ids_named(agc, name)
        if want <= seen:
            return seen
        if time.monotonic() > end:
            raise AssertionError(f"{len(want - seen)} started job(s) never listed under the name")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A clientToken already spent on one StartBatchEvaluation is refused with ConflictException when
    sent with a different job description, starts nothing, and still replays the original request.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-start.html
    """
    agc = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")

    traces = ctx.unique_name("/sim2real/behav-agc-token-reuse-")
    logs.create_log_group(logGroupName=traces, tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _absorb_gone(lambda: logs.delete_log_group(logGroupName=traces)))

    name = ctx.unique_name("sim2real_tokenreuse_")
    original = {
        "batchEvaluationName": name,
        "description": "nightly helpfulness baseline",
        "evaluators": [{"evaluatorId": "Builtin.Helpfulness"}],
        "dataSourceConfig": {
            "cloudWatchLogs": {"serviceNames": [ctx.unique_name("sim2real-orders-")], "logGroupNames": [traces]}
        },
        "clientToken": str(uuid.uuid4()),
        "tags": {"sim2real": CHECK},
    }
    started = agc.start_batch_evaluation(**original)
    job_id = started["batchEvaluationId"]
    ctx.on_cleanup(lambda: _discard(agc, job_id))

    altered = dict(original, description="weekly helpfulness baseline")
    code, message = _refusal(ctx, agc, altered)
    assert code == "ConflictException", f"reusing the clientToken with another description answered {code!r}"
    # The message quotes the caller's token between a fixed opening and a fixed close.
    assert message.startswith("clientToken '") and message.endswith(
        "' was already used with a different request payload"
    ), f"reusing the clientToken with another description answered the message {message!r}"

    job = agc.get_batch_evaluation(batchEvaluationId=job_id)
    assert job.get("description") == original["description"], (
        f"the refused request changed the job's description to {job.get('description')!r}"
    )
    seen = _listed(agc, name, {job_id}, 60.0)
    assert seen == {job_id}, f"{len(seen)} jobs are listed under the name after the refusal, expected 1"

    replay = agc.start_batch_evaluation(**original)
    replay_id = replay["batchEvaluationId"]
    if replay_id != job_id:
        ctx.on_cleanup(lambda: _discard(agc, replay_id))
    assert replay_id == job_id, "the original request replayed under its token returned a different job"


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


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
