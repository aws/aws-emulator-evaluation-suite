"""automation-api-step-typed-outputs-feed-the-next-step-and-the-run-outputs."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-api-step-typed-outputs-feed-the-next-step-and-the-run-outputs"
GROUP = "automation-outputs"
SERVICES = ["ssm"]

_TERMINAL = {"Success", "Failed", "TimedOut", "Cancelled"}
_WRITES = 3
_TARGET_WRITES = 5


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on every error but the resource's not-found."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _runbook() -> str:
    """Read a pointer, follow its value, page that parameter's history by the pointer's version,
    and list an absent name, then list the StringList of missing names again."""
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "sim2real output chaining",
        "parameters": {
            "Pointer": {"type": "String", "description": "parameter whose value names another"},
            "Absent": {"type": "String", "description": "a parameter name that was never written"},
        },
        "mainSteps": [
            {
                "name": "ReadPointer",
                "action": "aws:executeAwsApi",
                "inputs": {"Service": "ssm", "Api": "GetParameter", "Name": "{{ Pointer }}"},
                "outputs": [
                    {"Name": "Version", "Selector": "$.Parameter.Version", "Type": "Integer"},
                    {"Name": "Target", "Selector": "$.Parameter.Value", "Type": "String"},
                ],
            },
            {
                "name": "Follow",
                "action": "aws:executeAwsApi",
                "inputs": {"Service": "ssm", "Api": "GetParameter",
                           "Name": "{{ ReadPointer.Target }}"},
                "outputs": [{"Name": "Payload", "Selector": "$.Parameter.Value", "Type": "String"}],
            },
            {
                "name": "History",
                "action": "aws:executeAwsApi",
                "inputs": {"Service": "ssm", "Api": "GetParameterHistory",
                           "Name": "{{ ReadPointer.Target }}",
                           "MaxResults": "{{ ReadPointer.Version }}"},
                "outputs": [
                    {"Name": "Values", "Selector": "$.Parameters..Value", "Type": "StringList"},
                ],
            },
            {
                "name": "Survey",
                "action": "aws:executeAwsApi",
                "inputs": {"Service": "ssm", "Api": "GetParameters",
                           "Names": ["{{ ReadPointer.Target }}", "{{ Absent }}"]},
                "outputs": [
                    {"Name": "Missing", "Selector": "$.InvalidParameters", "Type": "StringList"},
                ],
            },
            {
                "name": "Recheck",
                "action": "aws:executeAwsApi",
                "inputs": {"Service": "ssm", "Api": "GetParameters",
                           "Names": "{{ Survey.Missing }}"},
                "outputs": [
                    {"Name": "Missing", "Selector": "$.InvalidParameters", "Type": "StringList"},
                ],
            },
        ],
        "outputs": ["ReadPointer.Version", "Follow.Payload", "History.Values", "Survey.Missing",
                    "Recheck.Missing"],
    })


def _put(ssm, name: str, value: str, overwrite: bool) -> int:
    return ssm.put_parameter(Name=name, Value=value, Type="String", Overwrite=overwrite)["Version"]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """An API step's Integer output sets a later request's integer MaxResults, its String output
    names the parameter a later step reads, and a StringList output is sent whole as a later list
    input; the run's Outputs report what each of those requests returned.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-action-executeAwsApi.html
    """
    ssm = ctx.client("ssm")
    root = "/" + ctx.unique_name("sim2real-chain-")
    pointer, target, absent = f"{root}/pointer", f"{root}/target", f"{root}/never-written"
    payload = ctx.unique_name("payload-")
    values = [f"{payload}-{n}" for n in range(1, _TARGET_WRITES + 1)]

    ssm.put_parameter(Name=target, Value=values[0], Type="String",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=target), "ParameterNotFound"))
    for value in values[1:]:
        _put(ssm, target, value, True)
    ssm.put_parameter(Name=pointer, Value=f"{root}/stale", Type="String",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_parameter(Name=pointer), "ParameterNotFound"))
    for _ in range(_WRITES - 2):
        _put(ssm, pointer, f"{root}/stale", True)
    version = _put(ssm, pointer, target, True)
    assert version == _WRITES, f"the last overwrite reported version {version!r}, expected {_WRITES}"

    name = ctx.unique_name("sim2real-chain-rb-")
    ssm.create_document(
        Name=name, Content=_runbook(), DocumentType="Automation", DocumentFormat="JSON",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=name), "InvalidDocument"))

    execution_id = ssm.start_automation_execution(
        DocumentName=name, Parameters={"Pointer": [pointer], "Absent": [absent]}
    )["AutomationExecutionId"]

    def halt() -> None:
        status = ssm.get_automation_execution(AutomationExecutionId=execution_id)[
            "AutomationExecution"
        ]["AutomationExecutionStatus"]
        if status not in _TERMINAL:
            ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")

    ctx.on_cleanup(_teardown(halt, "AutomationExecutionNotFoundException"))

    left = ctx.time_left()
    deadline = time.monotonic() + (240.0 if left is None else min(240.0, left - 60))
    while True:
        done = ssm.get_automation_execution(AutomationExecutionId=execution_id)[
            "AutomationExecution"
        ]
        if done["AutomationExecutionStatus"] in _TERMINAL:
            break
        if time.monotonic() > deadline:
            raise AssertionError(
                f"execution still {done['AutomationExecutionStatus']!r} at the deadline"
            )
        time.sleep(2)

    failures = [s.get("FailureMessage") for s in done.get("StepExecutions", [])
                if s.get("StepStatus") != "Success"]
    assert done["AutomationExecutionStatus"] == "Success", (
        f"the run ended {done['AutomationExecutionStatus']!r}, expected 'Success'; "
        f"step failures: {failures!r}"
    )
    assert done["Outputs"] == {
        "ReadPointer.Version": [str(_WRITES)],
        "Follow.Payload": [values[-1]],
        "History.Values": values[:_WRITES],
        "Survey.Missing": [absent],
        "Recheck.Missing": [absent],
    }, f"the run reported Outputs {done['Outputs']!r}"

    steps = {s["StepName"]: s for page in ssm.get_paginator(
        "describe_automation_step_executions").paginate(AutomationExecutionId=execution_id)
        for s in page["StepExecutions"]}
    sent = {step: {key: steps[step]["Inputs"].get(key) for key in keys}
            for step, keys in (("Follow", ["Name"]), ("History", ["Name", "MaxResults"]),
                               ("Recheck", ["Names"]))}
    assert sent == {
        "Follow": {"Name": json.dumps(target)},
        "History": {"Name": json.dumps(target), "MaxResults": json.dumps(_WRITES)},
        "Recheck": {"Names": json.dumps([absent])},
    }, f"the chained steps were sent {sent!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
