"""start-batch-evaluation-malformed-insight-id-rejected."""
from __future__ import annotations

import re
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "start-batch-evaluation-malformed-insight-id-rejected"
GROUP = "error-semantics"
SERVICES = ["bedrock-agentcore"]

_FINISHED = {"COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED"}
_KNOWN_INSIGHT = "Builtin.FailureAnalysis"
# Neither the Builtin.<name> form nor a custom insight id ending in a 10-character suffix.
_MALFORMED_INSIGHT = "FailureAnalysis"
_JOB_ID_PATTERN = r"[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}"
_INSIGHT_ID_PATTERN = r"(Builtin\.[a-zA-Z0-9._-]+|[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10})"


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """StartBatchEvaluation refuses an insight id outside the insight id pattern and creates no job,
    while the same request naming Builtin.FailureAnalysis starts a job that completes with it.
    """
    agentcore = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")

    trace_group = ctx.unique_name("/sim2real/agentcore-insight")
    logs.create_log_group(logGroupName=trace_group, tags={"sim2real": CHECK})
    ctx.on_cleanup(
        _teardown(lambda: logs.delete_log_group(logGroupName=trace_group), "ResourceNotFoundException")
    )

    stamp = str(int(time.time() * 1000))[-10:]
    refused_name = f"sim2realInsightBad{stamp}"
    accepted_name = f"sim2realInsightOk{stamp}"
    source = {
        "cloudWatchLogs": {"serviceNames": ["s2r-insight-agent.DEFAULT"], "logGroupNames": [trace_group]}
    }

    def start(name, insight_id):
        return agentcore.start_batch_evaluation(
            batchEvaluationName=name,
            insights=[{"insightId": insight_id}],
            dataSourceConfig=source,
            tags={"sim2real": CHECK},
        )

    code, message = _refusal(agentcore, ctx, lambda: start(refused_name, _MALFORMED_INSIGHT))
    expected = (
        "1 validation error detected: Value at 'insights.1.member.insightId' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: {_INSIGHT_ID_PATTERN}"
    )
    assert (code, message) == ("ValidationException", expected), (
        f"malformed insight id: expected ValidationException with the exact message, got {(code, message)!r}"
    )

    # Positive control: the legal neighbour, one known built-in insight, is accepted.
    started = start(accepted_name, _KNOWN_INSIGHT)
    job_id = started["batchEvaluationId"]
    ctx.on_cleanup(
        _teardown(lambda: _delete_finished(agentcore, job_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(_JOB_ID_PATTERN, job_id), (
        f"expected a batchEvaluationId of the form <name>-<10 alphanumerics>, got {job_id!r}"
    )
    assert started["batchEvaluationName"] == accepted_name, (
        f"expected the started job to carry name {accepted_name!r}, got {started['batchEvaluationName']!r}"
    )

    job = _until_finished(agentcore, job_id)
    assert job["status"] == "COMPLETED", f"expected the control job to complete, got {job['status']!r}"
    assert job.get("insights") == [{"insightId": _KNOWN_INSIGHT}], (
        f"expected GetBatchEvaluation to report the requested insight, got {job.get('insights')!r}"
    )

    names = _listing_with(agentcore, accepted_name)
    assert refused_name not in names, (
        f"the refused request still created a job named {refused_name!r} in ListBatchEvaluations"
    )


def _refusal(agentcore, ctx, call):
    """The (code, message) of the refused call; an accepted call registers its job's delete and fails."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    stray = answer["batchEvaluationId"]
    ctx.on_cleanup(
        _teardown(lambda: _delete_finished(agentcore, stray), "ResourceNotFoundException")
    )
    raise AssertionError(f"expected a refusal, but the call was accepted: status {answer.get('status')!r}")


def _until_finished(agentcore, job_id, budget_s=240.0):
    deadline = time.monotonic() + budget_s
    while True:
        job = agentcore.get_batch_evaluation(batchEvaluationId=job_id)
        if job["status"] in _FINISHED:
            return job
        if time.monotonic() > deadline:
            raise AssertionError(f"batch evaluation still {job['status']!r} after {budget_s}s")
        time.sleep(2)


def _listed_names(agentcore):
    names, token = set(), None
    for _ in range(20):
        page = agentcore.list_batch_evaluations(**({"nextToken": token} if token else {}))
        names.update(item["batchEvaluationName"] for item in page["batchEvaluations"])
        token = page.get("nextToken")
        if not token:
            return names
    raise AssertionError("ListBatchEvaluations kept returning a nextToken after 20 pages")


def _listing_with(agentcore, name, attempts=10):
    """Every listed job name, read until the listing includes ``name``."""
    for _ in range(attempts):
        names = _listed_names(agentcore)
        if name in names:
            return names
        time.sleep(2)
    raise AssertionError(f"the accepted job {name!r} never appeared in ListBatchEvaluations")


def _delete_finished(agentcore, job_id):
    """Delete the job once it has finished, so the delete is never refused as in progress."""
    _until_finished(agentcore, job_id, budget_s=60.0)
    agentcore.delete_batch_evaluation(batchEvaluationId=job_id)


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
