"""start-batch-evaluation-source-without-log-group-selector-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "start-batch-evaluation-source-without-log-group-selector-rejected"
GROUP = "batch-evaluation"
SERVICES = ["bedrock-agentcore"]

_DONE = {"COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED"}
_ONE_SELECTOR = "cloudWatchLogs must have exactly one of logGroupNames or logGroupNamePrefixes"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call):
    """(code, message) of the error ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the request was accepted, answering {answer!r}")


def _job_name(tag: str) -> str:
    """A job name of letters, digits and underscores, unique per run."""
    return f"sim2real_{tag}_{uuid.uuid4().hex[:16]}"


def _names_listed(agentcore) -> set:
    """Every batch evaluation name ListBatchEvaluations returns, across all its pages."""
    names, token = set(), None
    while True:
        page = agentcore.list_batch_evaluations(**({"nextToken": token} if token else {}))
        names.update(item["batchEvaluationName"] for item in page["batchEvaluations"])
        token = page.get("nextToken")
        if not token:
            return names


def _stop_then_delete(agentcore, job_id: str) -> None:
    """Stop the job if it still runs, wait for a final status, then delete it."""
    try:
        agentcore.stop_batch_evaluation(batchEvaluationId=job_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ConflictException":
            raise
    deadline = time.monotonic() + 180
    while agentcore.get_batch_evaluation(batchEvaluationId=job_id)["status"] not in _DONE:
        if time.monotonic() > deadline:
            raise AssertionError("batch evaluation still not finished 180 s after its stop")
        time.sleep(2)
    agentcore.delete_batch_evaluation(batchEvaluationId=job_id)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A batch evaluation's CloudWatch Logs source must select log groups by names or by prefixes;
    one naming only its service is refused and starts no job, while the same source with a prefix runs.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/batch-evaluations-start.html
    """
    agentcore = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")

    prefix = f"/sim2real/{uuid.uuid4().hex[:12]}/"
    group = prefix + "agent-spans"
    logs.create_log_group(logGroupName=group, tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=group),
                             "ResourceNotFoundException"))
    service = "sim2real_agent.DEFAULT"
    evaluators = [{"evaluatorId": "Builtin.Helpfulness"}]

    accepted_name = _job_name("prefix")
    started = agentcore.start_batch_evaluation(
        batchEvaluationName=accepted_name,
        dataSourceConfig={"cloudWatchLogs": {"serviceNames": [service],
                                             "logGroupNamePrefixes": [prefix]}},
        evaluators=evaluators, tags={"sim2real": CHECK})
    job_id = started["batchEvaluationId"]
    ctx.on_cleanup(_teardown(lambda: _stop_then_delete(agentcore, job_id),
                             "ResourceNotFoundException"))
    read = agentcore.get_batch_evaluation(batchEvaluationId=job_id)
    source = read["dataSourceConfig"]["cloudWatchLogs"]
    assert source.get("logGroupNamePrefixes") == [prefix], (
        f"the started job reads back prefixes {source.get('logGroupNamePrefixes')!r}, expected [{prefix!r}]")
    assert source.get("serviceNames") == [service], (
        f"the started job reads back service names {source.get('serviceNames')!r}")
    assert read["batchEvaluationName"] == accepted_name, (
        f"the started job reads back name {read['batchEvaluationName']!r}")

    refused_name = _job_name("noselector")
    code, message = _refusal(lambda: agentcore.start_batch_evaluation(
        batchEvaluationName=refused_name,
        dataSourceConfig={"cloudWatchLogs": {"serviceNames": [service]}},
        evaluators=evaluators, tags={"sim2real": CHECK}))
    assert (code, message) == ("ValidationException", _ONE_SELECTOR), (
        f"a source naming no log group was answered {code!r} {message!r}")

    listed = _names_listed(agentcore)
    assert accepted_name in listed, "the accepted job is missing from ListBatchEvaluations"
    assert refused_name not in listed, "the refused request still left a job in ListBatchEvaluations"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
