"""aws-sdk-lambda-invoke-async-and-response-stream-tasks-rejected."""
from __future__ import annotations

import io
import json
import time
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "aws-sdk-lambda-invoke-async-and-response-stream-tasks-rejected"
GROUP = "sdk-integration-actions"
SERVICES = ["lambda", "stepfunctions"]

_HANDLER = '''
def handler(event, context):
    return {"mirrored": event["marker"], "length": len(event["marker"])}
'''


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _reap_log_group(logs, name: str) -> None:
    """Delete ``name`` until three consecutive reads find it absent, else raise."""
    deadline = time.monotonic() + 40
    absent = 0
    while absent < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name!r} kept reappearing after deletes")
            time.sleep(3)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _trust(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    })


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _machine_names(sfn) -> set:
    return {
        m["name"]
        for page in sfn.get_paginator("list_state_machines").paginate()
        for m in page["stateMachines"]
    }


def _definition(action: str, fn_arn: str) -> str:
    return json.dumps({
        "StartAt": "CallFunction",
        "States": {"CallFunction": {
            "Type": "Task",
            "Resource": f"arn:aws:states:::aws-sdk:lambda:{action}",
            "Parameters": {"FunctionName": fn_arn, "Payload": {"marker.$": "$.marker"}},
            "End": True,
        }},
    })


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """The Lambda SDK integration refuses invokeAsync and invokeWithResponseStream at definition
    time, while the same Task calling invoke is accepted and runs the function.
    """
    iam = ctx.client("iam")
    lam = ctx.client("lambda")
    sfn = ctx.client("stepfunctions")
    logs = ctx.client("logs")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    fn = ctx.unique_name("sim2real-xsvc-mirror-")
    fn_arn_planned = f"arn:aws:lambda:{ctx.region}:{ctx.account}:function:{fn}"

    # The machine role and its policy come first so the grant is in effect by the first run.
    machine_role = ctx.unique_name("sim2real-xsvc-sfnr-")
    iam.create_role(RoleName=machine_role, AssumeRolePolicyDocument=_trust("states.amazonaws.com"),
                    Tags=tag)
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, machine_role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=machine_role, PolicyName="invoke-one-function",
                        PolicyDocument=json.dumps({
                            "Version": "2012-10-17",
                            "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction",
                                           "Resource": fn_arn_planned}],
                        }))
    machine_role_arn = iam.get_role(RoleName=machine_role)["Role"]["Arn"]

    fn_role = ctx.unique_name("sim2real-xsvc-fnr-")
    iam.create_role(RoleName=fn_role, AssumeRolePolicyDocument=_trust("lambda.amazonaws.com"),
                    Tags=tag)
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, fn_role), "NoSuchEntity"))
    fn_role_arn = iam.get_role(RoleName=fn_role)["Role"]["Arn"]

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("app.py", _HANDLER)
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    fn_arn = None
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn, Runtime="python3.13", Handler="app.handler", Role=fn_role_arn,
                Code={"ZipFile": buf.getvalue()}, Timeout=15, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            # The execution role propagates to Lambda after create_role returns.
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert fn_arn == fn_arn_planned, f"the function ARN has an unexpected shape: {fn_arn!r}"
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(FunctionName=fn,
                                              WaiterConfig={"Delay": 2, "MaxAttempts": 60})

    for action in ("invokeAsync", "invokeWithResponseStream"):
        refused = ctx.unique_name("sim2real-xsvc-sm-")
        got = _refusal(lambda a=action, n=refused: sfn.create_state_machine(
            name=n, definition=_definition(a, fn_arn), roleArn=machine_role_arn,
            tags=[{"key": "sim2real", "value": CHECK}],
        ))
        expected = (
            "InvalidDefinition",
            "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: The resource provided "
            f"arn:aws:states:::aws-sdk:lambda:{action} is not recognized. The value is not a "
            "valid resource ARN, or the resource is not available in this region. at "
            "/States/CallFunction/Resource'",
        )
        assert got == expected, f"a Task calling lambda:{action} was answered {got!r}"
        assert refused not in _machine_names(sfn), (
            f"the refused definition calling lambda:{action} still left a state machine behind"
        )

    machine = ctx.unique_name("sim2real-xsvc-sm-")
    machine_arn = None
    for attempt in range(10):
        try:
            machine_arn = sfn.create_state_machine(
                name=machine, definition=_definition("invoke", fn_arn), roleArn=machine_role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )["stateMachineArn"]
            break
        except ClientError as exc:
            # A just-created role is not yet assumable by the service principal.
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    ctx.on_cleanup(_teardown(lambda: sfn.delete_state_machine(stateMachineArn=machine_arn),
                             "StateMachineDoesNotExist"))

    # fixed-wait: no API reports when a new inline grant takes effect, and a run started
    # before it does would fail inside the integration rather than be refused.
    time.sleep(20)
    marker = uuid.uuid4().hex
    exec_arn = sfn.start_execution(stateMachineArn=machine_arn,
                                   input=json.dumps({"marker": marker}))["executionArn"]
    desc = None
    for _ in range(50):
        desc = sfn.describe_execution(executionArn=exec_arn)
        if desc["status"] != "RUNNING":
            break
        time.sleep(1)
    assert desc["status"] == "SUCCEEDED", (
        f"the invoke run ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    output = json.loads(desc["output"])
    assert output.get("StatusCode") == 200, f"the invoke task reported {output!r}"
    payload = output.get("Payload")
    # The SDK integration hands back the function's response blob as a JSON string.
    assert isinstance(payload, str), f"the invoke task's Payload is not a string: {payload!r}"
    assert json.loads(payload) == {"mirrored": marker, "length": len(marker)}, (
        f"the invoke task returned payload {payload!r}, not the handler's answer for the marker"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
