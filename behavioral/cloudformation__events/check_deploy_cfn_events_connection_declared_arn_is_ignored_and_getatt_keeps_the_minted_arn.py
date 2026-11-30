"""deploy-cfn-events-connection-declared-arn-is-ignored-and-getatt-keeps-the-minted-arn."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-events-connection-declared-arn-is-ignored-and-getatt-keeps-the-minted-arn"
GROUP = "deploy"
SERVICES = ["cloudformation", "events"]

_STACK_TERMINAL = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _body(conn_name: str, description: str, declared_arn: str | None) -> str:
    props = {
        "Name": conn_name,
        "Description": description,
        "AuthorizationType": "API_KEY",
        "AuthParameters": {
            "ApiKeyAuthParameters": {"ApiKeyName": "x-sim2real-key", "ApiKeyValue": {"Ref": "KeyValue"}}
        },
    }
    if declared_arn is not None:
        props["Arn"] = declared_arn
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"KeyValue": {"Type": "String", "NoEcho": True}},
        "Resources": {"Conn": {"Type": "AWS::Events::Connection", "Properties": props}},
        "Outputs": {
            "ConnRef": {"Value": {"Ref": "Conn"}},
            "ConnArn": {"Value": {"Fn::GetAtt": ["Conn", "Arn"]}},
        },
    })


def _settle(cfn, stack_id: str, budget_s: float = 420.0) -> dict:
    """Poll the stack until it reaches a terminal status; raise if the budget runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if stack["StackStatus"] in _STACK_TERMINAL:
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {budget_s}s")
        time.sleep(2)


def _outputs(stack: dict) -> dict:
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def _remove_stack(cfn, stack_id: str) -> None:
    try:
        cfn.delete_stack(StackName=stack_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError" and "does not exist" in str(exc):
            return
        raise
    stack = _settle(cfn, stack_id, budget_s=420.0)
    if stack["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended in {stack['StackStatus']!r}")


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` the call raises; an unexpected success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags(
    "axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """Arn on AWS::Events::Connection is read-only: a template that declares another ARN still
    updates in place, and GetAtt Arn and DescribeConnection keep the ARN the service minted.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-events-connection.html
    """
    cfn = ctx.client("cloudformation")
    events = ctx.client("events")

    conn_name = ctx.unique_name("sim2real-xsvc-conn-")[:64]
    stack_name = ctx.unique_name("sim2real-xsvc-connarn-")
    params = [{"ParameterKey": "KeyValue", "ParameterValue": uuid.uuid4().hex}]
    stack_tags = [{"Key": "sim2real", "Value": CHECK}]

    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_body(conn_name, "first", None),
        Parameters=params, Tags=stack_tags,
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _remove_stack(cfn, sid))
    stack = _settle(cfn, stack_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"the stack must create, got {stack['StackStatus']!r}"
    )

    out = _outputs(stack)
    assert out.get("ConnRef") == conn_name, f"Ref must be the connection name, got {out.get('ConnRef')!r}"
    minted = events.describe_connection(Name=conn_name)["ConnectionArn"]
    assert out.get("ConnArn") == minted, (
        f"GetAtt Arn must equal the connection's own ARN {minted!r}, got {out.get('ConnArn')!r}"
    )
    prefix = f"arn:aws:events:{ctx.region}:{ctx.account}:connection/{conn_name}/"
    assert minted.startswith(prefix) and len(minted) > len(prefix), (
        f"connection ARN must be {prefix}<id>, got {minted!r}"
    )

    # The template now declares an ARN of the same shape but another id, beside a real change.
    declared = f"{prefix}{uuid.uuid4()}"
    assert declared != minted, "the declared ARN must differ from the minted one"
    cfn.update_stack(
        StackName=stack_id, TemplateBody=_body(conn_name, "second", declared),
        Parameters=params, Tags=stack_tags,
    )
    stack = _settle(cfn, stack_id)
    assert stack["StackStatus"] == "UPDATE_COMPLETE", (
        f"an update that declares Arn must still apply, got {stack['StackStatus']!r}"
    )
    after = events.describe_connection(Name=conn_name)
    got = (after["ConnectionArn"], after.get("Description"), _outputs(stack).get("ConnArn"))
    assert got == (minted, "second", minted), (
        "the Description change must apply while the ARN stays the minted one, expected "
        f"{(minted, 'second', minted)!r}, got {got!r}"
    )

    # Dropping the declared Arn again is an ordinary in-place update on the same connection.
    cfn.update_stack(
        StackName=stack_id, TemplateBody=_body(conn_name, "third", None),
        Parameters=params, Tags=stack_tags,
    )
    stack = _settle(cfn, stack_id)
    assert stack["StackStatus"] == "UPDATE_COMPLETE", (
        f"the update without Arn must apply, got {stack['StackStatus']!r}"
    )
    after = events.describe_connection(Name=conn_name)
    got = (after["ConnectionArn"], after.get("Description"), _outputs(stack).get("ConnArn"))
    assert got == (minted, "third", minted), (
        f"expected {(minted, 'third', minted)!r} after the in-place update, got {got!r}"
    )

    _remove_stack(cfn, stack_id)
    gone = _refusal(lambda: events.describe_connection(Name=conn_name))
    expected = ("ResourceNotFoundException", f"Failed to describe the connection(s). Connection '{conn_name}' does not exist.")
    assert gone == expected, f"the stack delete must remove the connection, expected {expected!r}, got {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
