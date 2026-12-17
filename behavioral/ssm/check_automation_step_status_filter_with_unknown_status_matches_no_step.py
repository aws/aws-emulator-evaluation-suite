"""automation-step-status-filter-with-unknown-status-matches-no-step."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-step-status-filter-with-unknown-status-matches-no-step"
GROUP = "automation-step-filters"
SERVICES = ["ssm"]

_NOT_DONE = ("Pending", "InProgress", "Waiting", "Cancelling")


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


def _statuses(ssm, execution_id: str, wanted: list) -> list:
    """(step name, step status) of every step the StepExecutionStatus filter keeps."""
    kept, token = [], None
    while True:
        page = ssm.describe_automation_step_executions(
            AutomationExecutionId=execution_id,
            Filters=[{"Key": "StepExecutionStatus", "Values": wanted}],
            **({"NextToken": token} if token else {}),
        )
        kept += [(s["StepName"], s["StepStatus"]) for s in page["StepExecutions"]]
        token = page.get("NextToken")
        if not token:
            return kept


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A StepExecutionStatus filter keeps the steps whose status it names, matched exactly: a
    status no step can have, or a lower-cased one, keeps no step and is not refused.
    """
    ssm = ctx.client("ssm")
    runbook = ctx.unique_name("sim2real-stepstatus-rb-")
    ssm.create_document(
        Name=runbook,
        DocumentType="Automation",
        DocumentFormat="JSON",
        Content=json.dumps({
            "schemaVersion": "0.3",
            "description": "Two short pauses.",
            "mainSteps": [
                {"name": "first", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}},
                {"name": "second", "action": "aws:sleep", "inputs": {"Duration": "PT1S"}},
            ],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=runbook), "InvalidDocument"))

    execution_id = ssm.start_automation_execution(DocumentName=runbook)["AutomationExecutionId"]
    deadline = time.monotonic() + 180
    while True:
        status = ssm.get_automation_execution(AutomationExecutionId=execution_id)[
            "AutomationExecution"
        ]["AutomationExecutionStatus"]
        if status not in _NOT_DONE:
            break
        assert time.monotonic() < deadline, f"the runbook was still {status!r} after 180 s"
        time.sleep(2)
    assert status == "Success", f"the two-pause runbook ended {status!r}, expected 'Success'"

    succeeded = sorted(_statuses(ssm, execution_id, ["Success"]))
    assert succeeded == [("first", "Success"), ("second", "Success")], (
        f"StepExecutionStatus Success kept {succeeded!r}, expected both steps"
    )
    either = sorted(_statuses(ssm, execution_id, ["Failed", "Success"]))
    assert either == succeeded, f"Failed or Success kept {either!r}, expected {succeeded!r}"

    failed = _statuses(ssm, execution_id, ["Failed"])
    assert failed == [], f"StepExecutionStatus Failed kept {failed!r} from a run that succeeded"
    unknown = _statuses(ssm, execution_id, ["Finished"])
    assert unknown == [], f"the unknown status 'Finished' kept {unknown!r}, expected no step"
    lowered = _statuses(ssm, execution_id, ["success"])
    assert lowered == [], f"the lower-cased status 'success' kept {lowered!r}, expected no step"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
