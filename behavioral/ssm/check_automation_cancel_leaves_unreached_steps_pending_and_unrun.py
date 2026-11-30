"""automation-cancel-leaves-unreached-steps-pending-and-unrun."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-cancel-leaves-unreached-steps-pending-and-unrun"
GROUP = "automation"
SERVICES = ["ssm"]

_DONE = {"Success", "Failed", "Cancelled", "TimedOut"}

_RUNBOOK = json.dumps({
    "schemaVersion": "0.3",
    "description": "sim2real pause then stamp runbook",
    "parameters": {"Hold": {"type": "String"}, "Stamp": {"type": "String"}},
    "mainSteps": [
        {"name": "linger", "action": "aws:sleep", "inputs": {"Duration": "{{Hold}}"}},
        {
            "name": "stamp",
            "action": "aws:executeAwsApi",
            "isEnd": True,
            "inputs": {
                "Service": "ssm",
                "Api": "PutParameter",
                "Name": "{{Stamp}}",
                "Value": "stamped",
                "Type": "String",
            },
        },
    ],
})


def _gone_ok(undo, *codes: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in codes:
                return
            raise

    return run_undo


def _wait(read, done, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {seen!r}")
        time.sleep(2)


def _execution(ssm, execution_id: str) -> dict:
    return ssm.get_automation_execution(AutomationExecutionId=execution_id)["AutomationExecution"]


def _stop_unless_done(ssm, execution_id: str):
    """Cancel an execution still running at teardown and wait until it is terminal."""
    def undo() -> None:
        if _execution(ssm, execution_id)["AutomationExecutionStatus"] in _DONE:
            return
        ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")
        _wait(lambda: _execution(ssm, execution_id)["AutomationExecutionStatus"],
              lambda s: s in _DONE, "cancelled execution terminal", 60)

    return undo


def _step_states(ssm, execution_id: str) -> dict:
    listed = ssm.describe_automation_step_executions(
        AutomationExecutionId=execution_id)["StepExecutions"]
    return {s["StepName"]: s["StepStatus"] for s in listed}


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Cancelling an automation during its first step ends it Cancelled with that step Cancelled;
    the step after it stays Pending and never acts, while an uncancelled twin runs both to Success.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-statuses.html
    """
    ssm = ctx.client("ssm")
    control_stamp = "/" + ctx.unique_name("sim2real-cxl-control-")
    cancelled_stamp = "/" + ctx.unique_name("sim2real-cxl-stopped-")
    for stamp in (control_stamp, cancelled_stamp):
        ctx.on_cleanup(_gone_ok(lambda n=stamp: ssm.delete_parameter(Name=n), "ParameterNotFound"))

    doc = ctx.unique_name("sim2real-cxl-doc-")
    ssm.create_document(Name=doc, DocumentType="Automation", DocumentFormat="JSON",
                        Content=_RUNBOOK, Tags=[{"Key": "sim2real", "Value": "cancel"}])
    ctx.on_cleanup(_gone_ok(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))
    _wait(lambda: ssm.describe_document(Name=doc)["Document"]["Status"],
          lambda s: s == "Active", "runbook Active", 60)

    control = ssm.start_automation_execution(
        DocumentName=doc, Parameters={"Hold": ["PT1S"], "Stamp": [control_stamp]},
    )["AutomationExecutionId"]
    ctx.on_cleanup(_stop_unless_done(ssm, control))
    stopped = ssm.start_automation_execution(
        DocumentName=doc, Parameters={"Hold": ["PT10M"], "Stamp": [cancelled_stamp]},
    )["AutomationExecutionId"]
    ctx.on_cleanup(_stop_unless_done(ssm, stopped))

    # The cancel must land while the long sleep is the running step.
    _wait(lambda: _step_states(ssm, stopped).get("linger"),
          lambda s: s == "InProgress", "long sleep running", 60)
    ssm.stop_automation_execution(AutomationExecutionId=stopped, Type="Cancel")

    finished = _wait(lambda: _execution(ssm, control),
                     lambda e: e["AutomationExecutionStatus"] in _DONE, "control terminal", 90)
    assert finished["AutomationExecutionStatus"] == "Success", (
        f"the uncancelled twin must reach Success; got {finished['AutomationExecutionStatus']!r} "
        f"({finished.get('FailureMessage')!r})"
    )
    control_steps = _step_states(ssm, control)
    assert control_steps == {"linger": "Success", "stamp": "Success"}, (
        f"the uncancelled twin runs both steps; got {control_steps!r}"
    )
    value = ssm.get_parameter(Name=control_stamp)["Parameter"]["Value"]
    assert value == "stamped", f"the twin's second step must write 'stamped'; got {value!r}"

    ended = _wait(lambda: _execution(ssm, stopped),
                  lambda e: e["AutomationExecutionStatus"] in _DONE, "cancelled terminal", 90)
    assert ended["AutomationExecutionStatus"] == "Cancelled", (
        f"a cancelled automation must end Cancelled; got {ended['AutomationExecutionStatus']!r}"
    )
    assert ended["ExecutionEndTime"] >= ended["ExecutionStartTime"], (
        f"a cancelled execution ends no earlier than it started; got start "
        f"{ended['ExecutionStartTime']!r} end {ended['ExecutionEndTime']!r}"
    )
    stopped_steps = _step_states(ssm, stopped)
    assert stopped_steps == {"linger": "Cancelled", "stamp": "Pending"}, (
        f"the interrupted step is Cancelled and the unreached one stays Pending; got "
        f"{stopped_steps!r}"
    )
    try:
        leaked = ssm.get_parameter(Name=cancelled_stamp)["Parameter"]["Value"]
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        raise AssertionError(f"the Pending step acted after the cancel: stamp holds {leaked!r}")
    assert got == ("ParameterNotFound", ""), (
        f"the unreached step's parameter must not exist; reading it gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
