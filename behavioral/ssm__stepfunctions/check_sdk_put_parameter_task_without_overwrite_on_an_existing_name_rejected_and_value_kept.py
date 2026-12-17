"""sdk-put-parameter-task-without-overwrite-on-an-existing-name-rejected-and-value-kept."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sdk-put-parameter-task-without-overwrite-on-an-existing-name-rejected-and-value-kept"
GROUP = "sdk-integration"
SERVICES = ["ssm", "stepfunctions"]

_EXISTS_NAME = "Ssm.ParameterAlreadyExistsException"
# An express state machine stays DELETING for a minute or more before it stops describing.
_WORKFLOW_GONE_WAIT_S = 420
_EXISTS_MSG = ("The parameter already exists. To overwrite this value, set the overwrite option in "
               "the request to true.")


def _gone_ok(fn, *missing: str):
    """Teardown running ``fn``; any error but the resource's own not-found codes propagates."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _refusal_of(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; an accepted call is itself a failure."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"a refusal was expected, but the call returned {got!r}")


def _definition() -> str:
    """PutParameter with Overwrite from input; the already-exists name has its own catcher."""
    def leaf(word: str) -> dict:
        return {"Type": "Pass", "Result": word, "ResultPath": "$.route", "End": True}

    return json.dumps({
        "StartAt": "Store",
        "States": {
            "Store": {
                "Type": "Task",
                "Resource": "arn:aws:states:::aws-sdk:ssm:putParameter",
                "Parameters": {
                    "Name.$": "$.name", "Value.$": "$.value", "Type": "String",
                    "Overwrite.$": "$.overwrite",
                },
                "ResultSelector": {"version.$": "$.Version"},
                "ResultPath": "$.stored",
                "Catch": [
                    {"ErrorEquals": [_EXISTS_NAME], "ResultPath": "$.fault", "Next": "Exists"},
                    {"ErrorEquals": ["States.ALL"], "ResultPath": "$.fault", "Next": "Other"},
                ],
                "Next": "Stored",
            },
            "Stored": leaf("stored"),
            "Exists": leaf("exists"),
            "Other": leaf("other"),
        },
    })


def _delete_workflow(sfn, arn: str) -> None:
    """Delete the workflow, then read until it is gone so the role it runs as outlives it."""
    sfn.delete_state_machine(stateMachineArn=arn)
    deadline = time.monotonic() + _WORKFLOW_GONE_WAIT_S
    wait = 2.0
    while True:
        try:
            sfn.describe_state_machine(stateMachineArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the workflow still describes {_WORKFLOW_GONE_WAIT_S} s after its delete")
        time.sleep(wait)
        wait = min(wait * 1.5, 10.0)


def _store(sfn, machine: str, name: str, value: str, overwrite: bool) -> dict:
    for attempt in range(8):
        res = sfn.start_sync_execution(stateMachineArn=machine, input=json.dumps(
            {"name": name, "value": value, "overwrite": overwrite}))
        assert res["status"] == "SUCCEEDED", (
            f"each route ends in a Pass state, yet the execution ended {res['status']!r}: "
            f"{res.get('error')!r} {res.get('cause')!r}")
        doc = json.loads(res["output"])
        # States.TaskFailed: the role could not be assumed yet while IAM propagates.
        if doc.get("fault", {}).get("Error") != "States.TaskFailed" or attempt == 7:
            return doc
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError("unreachable")


def _current(ssm, name: str) -> tuple[str, int]:
    p = ssm.get_parameter(Name=name)["Parameter"]
    return p["Value"], p["Version"]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A workflow's PutParameter task without Overwrite on a name that exists fails as
    Ssm.ParameterAlreadyExistsException and leaves the stored value and version as they were;
    the same task with Overwrite true replaces the value as version 2.

    Reference: https://docs.aws.amazon.com/step-functions/latest/dg/supported-services-awssdk.html
    """
    ssm = ctx.client("ssm")
    sfn = ctx.client("stepfunctions")
    iam = ctx.client("iam")
    base = ctx.unique_name("sim2real-xsvc-ssmput-")
    name = f"/{base}/setting"

    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "states.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role = iam.create_role(RoleName=base, AssumeRolePolicyDocument=json.dumps(trust),
                           Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=base), "NoSuchEntity"))
    iam.put_role_policy(RoleName=base, PolicyName="write-own-parameters", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "ssm:PutParameter",
            "Resource": f"arn:aws:ssm:{ctx.region}:{ctx.account}:parameter/{base}/*"}]}))
    ctx.on_cleanup(_gone_ok(
        lambda: iam.delete_role_policy(RoleName=base, PolicyName="write-own-parameters"),
        "NoSuchEntity"))

    machine = None
    for attempt in range(10):
        try:
            machine = sfn.create_state_machine(
                name=base, definition=_definition(), roleArn=role, type="EXPRESS",
                tags=[{"key": "sim2real", "value": CHECK}])["stateMachineArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))  # a new role becomes assumable with no signal to poll
    ctx.on_cleanup(_gone_ok(lambda m=machine: _delete_workflow(sfn, m), "StateMachineDoesNotExist"))
    # The task creates the parameter, so its delete is registered before the first execution.
    ctx.on_cleanup(_gone_ok(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))

    # Positive control: a name that does not exist yet is created by the task as version 1.
    first: dict = {}
    for attempt in range(8):
        first = _store(sfn, machine, name, "alpha", False)
        if first["route"] == "stored":
            break
        time.sleep(min(2 ** attempt, 10))  # the inline grant propagates with no signal to poll
    assert first["route"] == "stored", f"the new name took route {first['route']!r}: {first.get('fault')!r}"
    assert first["stored"]["version"] == 1, f"the task reported version {first['stored']['version']!r}"
    assert _current(ssm, name) == ("alpha", 1), f"the store reads {_current(ssm, name)!r} after the create"

    direct = _refusal_of(lambda: ssm.put_parameter(Name=name, Value="direct", Type="String"))
    assert direct == ("ParameterAlreadyExists", _EXISTS_MSG), (
        f"a direct PutParameter without Overwrite answered {direct!r}")

    blocked = _store(sfn, machine, name, "beta", False)
    assert blocked["route"] == "exists", (
        f"the existing name without Overwrite took route {blocked['route']!r}: {blocked.get('fault')!r}")
    assert blocked["fault"]["Error"] == _EXISTS_NAME, f"the caught error is {blocked['fault']['Error']!r}"
    lead = blocked["fault"]["Cause"].split(" (Service:")[0]
    assert lead == _EXISTS_MSG, f"the caught cause starts {lead!r}"
    assert "stored" not in blocked, f"the refused task still produced a result: {blocked['stored']!r}"
    assert _current(ssm, name) == ("alpha", 1), (
        f"the refused write changed the parameter to {_current(ssm, name)!r}")

    replaced = _store(sfn, machine, name, "beta", True)
    assert replaced["route"] == "stored", (
        f"the same write with Overwrite true took route {replaced['route']!r}: {replaced.get('fault')!r}")
    assert replaced["stored"]["version"] == 2, (
        f"the overwrite reported version {replaced['stored']['version']!r}, expected 2")
    assert _current(ssm, name) == ("beta", 2), f"after the overwrite the store reads {_current(ssm, name)!r}"
    history = [h["Value"] for page in ssm.get_paginator("get_parameter_history").paginate(Name=name)
               for h in page["Parameters"]]
    assert sorted(history) == ["alpha", "beta"], f"the parameter's history holds {history!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
