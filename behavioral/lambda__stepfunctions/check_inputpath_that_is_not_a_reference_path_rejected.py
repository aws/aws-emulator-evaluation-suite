"""inputpath-that-is-not-a-reference-path-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "inputpath-that-is-not-a-reference-path-rejected"
GROUP = "negative-classes"
SERVICES = ["lambda", "stepfunctions"]

_HANDLER = """
def handler(event, context):
    kind = type(event).__name__
    return {"kind": kind, "skus": [line["sku"] for line in event] if kind == "list" else None}
"""

_REFUSED = (
    "Invalid State Machine Definition: 'SCHEMA_VALIDATION_FAILED: Value must be a valid JSONPath. "
    "at /States/Lines/InputPath'"
)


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


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0,
                    budget_s: float = 180.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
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
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"log group still present after {budget_s}s of deletes; {absent} clean reads"
                )
            time.sleep(interval_s)


def _trust(service: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                       "Action": "sts:AssumeRole"}],
    })


def _error(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _zip_source() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.py", _HANDLER)
    return buf.getvalue()


def _delete_state_machine(sfn, arn: str) -> None:
    """Delete the state machine and wait until it is DELETING or gone.

    Every execution has ended by now, so nothing the deletion runs still uses the role.
    """
    _teardown(lambda: sfn.delete_state_machine(stateMachineArn=arn), "StateMachineDoesNotExist")()
    deadline = time.monotonic() + 30
    while time.monotonic() < deadline:
        try:
            if sfn.describe_state_machine(stateMachineArn=arn)["status"] == "DELETING":
                return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "StateMachineDoesNotExist":
                return
            raise
        time.sleep(2)
    raise AssertionError("state machine neither DELETING nor gone 30s after its delete")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateStateMachine refuses a Lambda task whose InputPath lacks the $ root and creates
    nothing; the same definition with a $-rooted path is accepted and hands the task that node.
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    sfn = ctx.client("stepfunctions")

    fn_role = ctx.unique_name("sim2real-xsvc-ipxfn-")
    fn_role_arn = iam.create_role(
        RoleName=fn_role, AssumeRolePolicyDocument=_trust("lambda.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=fn_role), "NoSuchEntity"))

    sm_role = ctx.unique_name("sim2real-xsvc-ipxsm-")
    sm_role_arn = iam.create_role(
        RoleName=sm_role, AssumeRolePolicyDocument=_trust("states.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=sm_role), "NoSuchEntity"))

    fn_name = ctx.unique_name("sim2real-xsvc-skus-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    # The role is new: Lambda refuses it with InvalidParameterValueException until it propagates.
    delay = 2.0
    for attempt in range(10):
        try:
            fn_arn = lam.create_function(
                FunctionName=fn_name, Runtime="python3.13", Role=fn_role_arn,
                Handler="index.handler", Code={"ZipFile": _zip_source()},
                Timeout=15, Tags={"sim2real": CHECK},
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.5, 10.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn_name),
                             "ResourceNotFoundException"))
    lam.get_waiter("function_active_v2").wait(
        FunctionName=fn_name, WaiterConfig={"Delay": 1, "MaxAttempts": 90})

    iam.put_role_policy(
        RoleName=sm_role, PolicyName="invoke-skus",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "lambda:InvokeFunction",
                           "Resource": [fn_arn, f"{fn_arn}:*"]}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=sm_role, PolicyName="invoke-skus"), "NoSuchEntity"))

    def definition(input_path: str) -> str:
        return json.dumps({
            "StartAt": "Lines",
            "States": {"Lines": {
                "Type": "Task",
                "Resource": "arn:aws:states:::lambda:invoke",
                "InputPath": input_path,
                "Parameters": {"FunctionName": fn_arn, "Payload.$": "$"},
                "OutputPath": "$.Payload",
                "End": True,
            }},
        })

    sm_name = ctx.unique_name("sim2real-xsvc-ipxsm-")
    sm_arn = f"arn:aws:states:{ctx.region}:{ctx.account}:stateMachine:{sm_name}"

    def create(input_path: str) -> str:
        arn = sfn.create_state_machine(
            name=sm_name, definition=definition(input_path), roleArn=sm_role_arn,
            tags=[{"key": "sim2real", "value": CHECK}],
        )["stateMachineArn"]
        ctx.on_cleanup(lambda: _delete_state_machine(sfn, arn))
        return arn

    got = _error(lambda: create("order.lines"))
    assert got == ("InvalidDefinition", _REFUSED), (
        f"an InputPath without the $ root gave {got!r}, expected InvalidDefinition {_REFUSED!r}"
    )
    absent = _error(lambda: sfn.describe_state_machine(stateMachineArn=sm_arn))
    assert absent == ("StateMachineDoesNotExist", f"State Machine Does Not Exist: '{sm_arn}'"), (
        f"after the refused create, DescribeStateMachine gave {absent!r}"
    )

    # The legal neighbour: the same path rooted at $ is accepted under the same name.
    created = create("$.order.lines")
    assert created == sm_arn, f"created state machine ARN has shape {created.split(':')[2:6]!r}"
    stored = json.loads(sfn.describe_state_machine(stateMachineArn=sm_arn)["definition"])
    assert stored["States"]["Lines"]["InputPath"] == "$.order.lines", (
        f"stored InputPath is {stored['States']['Lines']['InputPath']!r}"
    )
    # fixed-wait: IAM exposes no signal that a new role is assumable by the Task's service call.
    time.sleep(15)

    lines = [{"sku": "NUT-3", "qty": 2}, {"sku": "GEAR-8", "qty": 1}]
    exec_arn = sfn.start_execution(
        stateMachineArn=sm_arn, name=ctx.unique_name("ipx-"),
        input=json.dumps({"order": {"id": "ord-2002", "lines": lines}, "note": "rush"}),
    )["executionArn"]
    deadline = time.monotonic() + 120
    while (desc := sfn.describe_execution(executionArn=exec_arn))["status"] == "RUNNING":
        if time.monotonic() > deadline:
            raise AssertionError("execution still RUNNING after 120s")
        time.sleep(2)
    assert desc["status"] == "SUCCEEDED", (
        f"execution ended {desc['status']!r}: {desc.get('error')!r} {desc.get('cause')!r}"
    )
    assert json.loads(desc["output"]) == {"kind": "list", "skus": ["NUT-3", "GEAR-8"]}, (
        f"the function reported {desc['output']!r}, expected the selected two-line list"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
