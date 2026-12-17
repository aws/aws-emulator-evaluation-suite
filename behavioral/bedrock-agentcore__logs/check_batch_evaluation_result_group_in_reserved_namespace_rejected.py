"""batch-evaluation-result-group-in-reserved-namespace-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-evaluation-result-group-in-reserved-namespace-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore", "logs"]

_FINISHED = ("COMPLETED", "COMPLETED_WITH_ERRORS", "FAILED", "STOPPED")
_RESERVED_ROOT = "/aws/bedrock-agentcore/evaluations/"
_RESERVED = (
    "ValidationException",
    "logGroupName must not be under the service-reserved namespace '/aws/bedrock-agentcore/evaluations/' "
    "(except the default group '/aws/bedrock-agentcore/evaluations/batch-evaluations/results/default').",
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


def _remove_job(agc, job_id: str) -> None:
    """Delete the job after it stops running; a job already gone is fine."""
    deadline = time.monotonic() + 40.0
    while True:
        try:
            state = agc.get_batch_evaluation(batchEvaluationId=job_id)["status"]
            if state in _FINISHED:
                agc.delete_batch_evaluation(batchEvaluationId=job_id)
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"job still {state!r} after 40s, not deleted")
        time.sleep(2.0)


def _groups_named(logs, name: str) -> list[str]:
    """Log groups whose name is exactly ``name``."""
    found = []
    for page in logs.get_paginator("describe_log_groups").paginate(logGroupNamePrefix=name):
        found.extend(g["logGroupName"] for g in page["logGroups"] if g["logGroupName"] == name)
    return found


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A result log group under the reserved evaluations namespace is refused and never created,
    while the same request naming the caller's own group starts a job that reports that group."""
    agc = ctx.client("bedrock-agentcore")
    logs = ctx.client("logs")

    source = ctx.unique_name("/sim2real-xsvc/agc-in-")
    own_results = ctx.unique_name("/sim2real-xsvc/agc-out-")
    for name in (source, own_results):
        logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(lambda n=name: logs.delete_log_group(logGroupName=n),
                                 "ResourceNotFoundException"))
    reserved = ctx.unique_name(f"{_RESERVED_ROOT}sim2real-")
    # Deleted only if the refused request wrongly made it.
    ctx.on_cleanup(_teardown(lambda: logs.delete_log_group(logGroupName=reserved), "ResourceNotFoundException"))

    base = {
        "evaluators": [{"evaluatorId": "Builtin.Helpfulness"}],
        "dataSourceConfig": {"cloudWatchLogs": {"serviceNames": [ctx.unique_name("sim2real-agent-")],
                                                "logGroupNames": [source]}},
        "tags": {"sim2real": CHECK},
    }
    label = ctx.unique_name("sim2real_out_").replace("-", "_")[:44]

    try:
        wrong = agc.start_batch_evaluation(batchEvaluationName=f"{label}_rsv",
                                           outputConfig={"cloudWatchConfig": {"logGroupName": reserved}},
                                           clientToken=uuid.uuid4().hex + "rsv00", **base)
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(lambda j=wrong["batchEvaluationId"]: _remove_job(agc, j))
        raise AssertionError(f"a reserved-namespace result group was accepted, job {wrong['status']!r}")
    assert got == _RESERVED, f"the reserved result group answered {got!r}, not {_RESERVED!r}"

    made = agc.start_batch_evaluation(batchEvaluationName=f"{label}_own",
                                      outputConfig={"cloudWatchConfig": {"logGroupName": own_results}},
                                      clientToken=uuid.uuid4().hex + "own00", **base)
    job_id = made["batchEvaluationId"]
    ctx.on_cleanup(lambda: _remove_job(agc, job_id))
    read = agc.get_batch_evaluation(batchEvaluationId=job_id)
    dest = read["outputConfig"]["cloudWatchConfig"]
    assert (dest["logGroupName"], dest["resultDestination"]) == (own_results, "DEDICATED_LOG_GROUP"), (
        f"the control job reports destination {dest['resultDestination']!r} and "
        f"{'its own group' if dest['logGroupName'] == own_results else 'another group'}"
    )
    assert _groups_named(logs, reserved) == [], "the refused request created its reserved-namespace group"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
