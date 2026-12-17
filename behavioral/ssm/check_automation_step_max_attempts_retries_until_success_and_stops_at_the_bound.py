"""automation-step-max-attempts-retries-until-success-and-stops-at-the-bound."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automation-step-max-attempts-retries-until-success-and-stops-at-the-bound"
GROUP = "automation"
SERVICES = ["ssm"]

_ATTEMPTS = 3
_FINISHED = {"Success", "Failed", "TimedOut", "Cancelled", "CompletedWithSuccess",
             "CompletedWithFailure", "Rejected", "Exited"}

# Each attempt adds one to a counter parameter and fails until the count reaches passAt.
_SCRIPT = """
def tally(events, context):
    import boto3
    ssm = boto3.client("ssm")
    name = events["counter"]
    count = int(ssm.get_parameter(Name=name)["Parameter"]["Value"]) + 1
    ssm.put_parameter(Name=name, Value=str(count), Overwrite=True)
    if count < int(events["passAt"]):
        raise RuntimeError("attempt " + str(count) + " is below the passing attempt")
    return {"count": count}
"""


def _runbook() -> str:
    return json.dumps({
        "schemaVersion": "0.3",
        "description": "sim2real step retried under maxAttempts",
        "assumeRole": "{{ AutomationAssumeRole }}",
        "parameters": {
            "AutomationAssumeRole": {"type": "String"},
            "Counter": {"type": "String"},
            "PassAt": {"type": "Integer"},
        },
        "mainSteps": [{
            "name": "tallyAttempt",
            "action": "aws:executeScript",
            "maxAttempts": _ATTEMPTS,
            "onFailure": "Abort",
            "inputs": {
                "Runtime": "python3.11",
                "Handler": "tally",
                "Script": _SCRIPT,
                "InputPayload": {"counter": "{{ Counter }}", "passAt": "{{ PassAt }}"},
            },
            "outputs": [{"Name": "count", "Selector": "$.Payload.count", "Type": "Integer"}],
        }],
    })


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _counter(ctx, ssm, name: str) -> str:
    ssm.put_parameter(Name=name, Value="0", Type="String",
                      Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda n=name: ssm.delete_parameter(Name=n), "ParameterNotFound"))
    return name


def _finish(ctx, ssm, execution_id: str, reserve_s: float = 60.0) -> dict:
    """GetAutomationExecution read until the run reaches a terminal status."""
    budget = min(420.0, (ctx.time_left() or 480.0) - reserve_s)
    deadline = time.monotonic() + budget
    while True:
        run = ssm.get_automation_execution(AutomationExecutionId=execution_id)["AutomationExecution"]
        if run["AutomationExecutionStatus"] in _FINISHED:
            return run
        if time.monotonic() > deadline:
            raise AssertionError(
                f"automation still {run['AutomationExecutionStatus']!r} after {budget:.0f}s"
            )
        time.sleep(2)


def _stop_if_running(ctx, ssm, execution_id: str) -> None:
    """Cancel a run still going and wait for it to end, so its role outlives it."""
    status = ssm.get_automation_execution(
        AutomationExecutionId=execution_id)["AutomationExecution"]["AutomationExecutionStatus"]
    if status not in _FINISHED:
        ssm.stop_automation_execution(AutomationExecutionId=execution_id, Type="Cancel")
        _finish(ctx, ssm, execution_id, reserve_s=5.0)


def _role(ctx, iam, prefix_arn: str) -> str:
    """A role Automation assumes, allowed to read and write only this run's counters."""
    name = ctx.unique_name("sim2real-attempts-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ssm.amazonaws.com"},
        "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="counters", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": ["ssm:GetParameter", "ssm:PutParameter"],
                       "Resource": prefix_arn}],
    }))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="counters"), "NoSuchEntity"))
    return arn


def _start(ctx, ssm, document: str, role_arn: str, counter: str, pass_at: int) -> str:
    execution_id = ssm.start_automation_execution(
        DocumentName=document,
        Parameters={"AutomationAssumeRole": [role_arn], "Counter": [counter],
                    "PassAt": [str(pass_at)]},
    )["AutomationExecutionId"]
    ctx.on_cleanup(lambda e=execution_id: _stop_if_running(ctx, ssm, e))
    return execution_id


def _await_role(ctx, ssm, document: str, role_arn: str, counter: str) -> None:
    """Runs a first-attempt pass until one succeeds: a new role exposes no readiness signal."""
    last = "no run"
    for attempt in range(8):
        try:
            execution_id = _start(ctx, ssm, document, role_arn, counter, 1)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidAutomationExecutionParametersException":
                raise
            last = exc.response["Error"]["Message"]
        else:
            done = _finish(ctx, ssm, execution_id)
            if done["AutomationExecutionStatus"] == "Success":
                return
            last = f"{done['AutomationExecutionStatus']}: {done.get('FailureMessage')}"
        time.sleep(min(2 ** attempt, 16))
    raise AssertionError(f"the step never ran as the new role; last outcome {last!r}")


def _history(ssm, name: str) -> list[str]:
    pages = ssm.get_paginator("get_parameter_history").paginate(Name=name)
    versions = [v for page in pages for v in page["Parameters"]]
    return [v["Value"] for v in sorted(versions, key=lambda v: v["Version"])]


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A step that fails is run again up to its maxAttempts: it succeeds on the attempt that passes,
    and a step whose every attempt fails is run exactly maxAttempts times and then fails the run.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/automation-actions.html
    """
    ssm = ctx.client("ssm")
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-attempts-")
    role_arn = _role(ctx, iam, f"arn:aws:ssm:{ctx.region}:{ctx.account}:parameter/{base}-*")
    document = ctx.unique_name("sim2real-retry-")
    ssm.create_document(Name=document, Content=_runbook(), DocumentType="Automation",
                        DocumentFormat="JSON", Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=document), "InvalidDocument"))

    ready = _counter(ctx, ssm, f"{base}-ready")
    passing = _counter(ctx, ssm, f"{base}-pass")
    failing = _counter(ctx, ssm, f"{base}-fail")
    _await_role(ctx, ssm, document, role_arn, ready)

    recovered = _start(ctx, ssm, document, role_arn, passing, _ATTEMPTS)
    exhausted = _start(ctx, ssm, document, role_arn, failing, _ATTEMPTS + 2)

    good = _finish(ctx, ssm, recovered)
    assert good["AutomationExecutionStatus"] == "Success", (
        f"the run whose third attempt passes ended {good['AutomationExecutionStatus']!r}: "
        f"{good.get('FailureMessage')!r}"
    )
    good_step = good["StepExecutions"][0]
    assert good_step["StepStatus"] == "Success", (
        f"the retried step ended {good_step['StepStatus']!r}, expected 'Success'"
    )
    assert good_step["Outputs"]["count"] == [str(_ATTEMPTS)], (
        f"the passing attempt reported {good_step['Outputs']!r}, expected count {_ATTEMPTS}"
    )
    assert _history(ssm, passing) == ["0", "1", "2", "3"], (
        f"the counter took values {_history(ssm, passing)!r}: one write per attempt was expected"
    )

    bad = _finish(ctx, ssm, exhausted)
    assert bad["AutomationExecutionStatus"] == "Failed", (
        f"the run whose attempts all fail ended {bad['AutomationExecutionStatus']!r}"
    )
    bad_step = bad["StepExecutions"][0]
    assert bad_step["StepStatus"] == "Failed", (
        f"the step that never passed ended {bad_step['StepStatus']!r}, expected 'Failed'"
    )
    final = ssm.get_parameter(Name=failing)["Parameter"]["Value"]
    assert final == str(_ATTEMPTS), (
        f"the step that never passed ran {final!r} times, expected exactly {_ATTEMPTS}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
