"""automation-step-listing-with-two-start-time-after-values-rejected."""
from __future__ import annotations

import datetime
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-step-listing-with-two-start-time-after-values-rejected"
GROUP = "automation-step-filters"
SERVICES = ["ssm"]

_RUNNING = ("Pending", "InProgress", "Waiting", "Cancelling")


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused_with(fn) -> tuple[str, str]:
    """Code and message of the refusal ``fn`` meets; an accepted call fails the check."""
    try:
        accepted = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the listing was expected to be refused, yet it answered {accepted!r}")


def _iso(instant: datetime.datetime) -> str:
    return instant.astimezone(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _finished_run(ctx, ssm) -> str:
    """Runs a one-step pause runbook the check owns and returns the execution id once it ends."""
    runbook = ctx.unique_name("sim2real-steptime-rb-")
    body = {
        "schemaVersion": "0.3",
        "description": "Pauses for one second.",
        "mainSteps": [{"name": "hold", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}}],
    }
    ssm.create_document(
        Name=runbook,
        DocumentType="Automation",
        DocumentFormat="JSON",
        Content=json.dumps(body),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=runbook), "InvalidDocument"))
    execution_id = ssm.start_automation_execution(DocumentName=runbook)["AutomationExecutionId"]
    deadline = time.monotonic() + 180
    while True:
        status = ssm.get_automation_execution(AutomationExecutionId=execution_id)[
            "AutomationExecution"
        ]["AutomationExecutionStatus"]
        if status not in _RUNNING:
            break
        assert time.monotonic() < deadline, f"the pause runbook was still {status!r} after 180 s"
        time.sleep(2)
    assert status == "Success", f"the pause runbook ended {status!r}, expected 'Success'"
    return execution_id


def _step_names(ssm, execution_id: str, filters: list) -> list:
    names, token = [], None
    while True:
        page = ssm.describe_automation_step_executions(
            AutomationExecutionId=execution_id,
            Filters=filters,
            **({"NextToken": token} if token else {}),
        )
        names += [s["StepName"] for s in page["StepExecutions"]]
        token = page.get("NextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeAutomationStepExecutions takes one StartTimeAfter value: two values are refused with
    InvalidFilterValue, while each value alone filters the run's step by its start time.
    """
    ssm = ctx.client("ssm")
    execution_id = _finished_run(ctx, ssm)

    steps = ssm.describe_automation_step_executions(AutomationExecutionId=execution_id)[
        "StepExecutions"
    ]
    assert [s["StepName"] for s in steps] == ["hold"], (
        f"the finished run lists steps {[s['StepName'] for s in steps]!r}, expected ['hold']"
    )
    started = steps[0]["ExecutionStartTime"]
    earlier = _iso(started - datetime.timedelta(minutes=2))
    later = _iso(started + datetime.timedelta(minutes=5))

    before = [{"Key": "StartTimeAfter", "Values": [earlier]}]
    assert _step_names(ssm, execution_id, before) == ["hold"], (
        f"StartTimeAfter two minutes before the step listed "
        f"{_step_names(ssm, execution_id, before)!r}, expected ['hold']"
    )
    after = [{"Key": "StartTimeAfter", "Values": [later]}]
    assert _step_names(ssm, execution_id, after) == [], (
        f"StartTimeAfter five minutes after the step listed "
        f"{_step_names(ssm, execution_id, after)!r}, expected no step"
    )

    both = [{"Key": "StartTimeAfter", "Values": [earlier, later]}]
    got = _refused_with(
        lambda: ssm.describe_automation_step_executions(
            AutomationExecutionId=execution_id, Filters=both
        )
    )
    assert got == (
        "InvalidFilterValue",
        "Cannot specify duplicate filter values for StartTimeAfter",
    ), f"two StartTimeAfter values were refused as {got!r}"

    again = _step_names(ssm, execution_id, before)
    assert again == ["hold"], (
        f"after the refusal the single StartTimeAfter value listed {again!r}, expected ['hold']"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
