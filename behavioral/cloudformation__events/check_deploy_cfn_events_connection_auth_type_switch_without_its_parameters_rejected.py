"""deploy-cfn-events-connection-auth-type-switch-without-its-parameters-rejected."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-events-connection-auth-type-switch-without-its-parameters-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "events"]

_DONE = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}
_KEY_HEADER = "x-sim2real-token"
_USER = "sim2real-operator"


def _template(name: str, auth_type: str, auth_block: str) -> str:
    if auth_block == "key":
        auth = {"ApiKeyAuthParameters": {"ApiKeyName": _KEY_HEADER, "ApiKeyValue": {"Ref": "Secret"}}}
    else:
        auth = {"BasicAuthParameters": {"Username": _USER, "Password": {"Ref": "Secret"}}}
    resource = {
        "Type": "AWS::Events::Connection",
        "Properties": {"Name": name, "AuthorizationType": auth_type, "AuthParameters": auth},
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Secret": {"Type": "String", "NoEcho": True}},
        "Resources": {"Connection": resource},
        "Outputs": {"Arn": {"Value": {"Fn::GetAtt": ["Connection", "Arn"]}}},
    })


def _wait_done(cfn, stack_id: str, budget_s: float = 420.0) -> str:
    """The stack's status once it stops moving; raises when the budget is spent."""
    deadline = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _DONE:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack status still {status!r} after {budget_s}s")
        time.sleep(2)


def _drop_stack(cfn, stack_id: str) -> None:
    try:
        cfn.delete_stack(StackName=stack_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError" and "does not exist" in str(exc):
            return
        raise
    status = _wait_done(cfn, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended in {status!r}")


def _auth_view(events, name: str) -> tuple:
    conn = events.describe_connection(Name=name)
    params = conn.get("AuthParameters", {})
    return (
        conn["ConnectionArn"],
        conn["AuthorizationType"],
        params.get("ApiKeyAuthParameters", {}).get("ApiKeyName"),
        params.get("BasicAuthParameters", {}).get("Username"),
    )


def _code_and_message(fn) -> tuple[str, str]:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {result!r}")


@tags(
    "axis:rejection", "cap:c3", "cap:c4", "concern:deploy", "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A stack update moving a Connection to BASIC while it still carries API key parameters is
    refused and rolled back with the connection unchanged; BASIC with basic parameters applies.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-events-connection.html
    """
    cfn = ctx.client("cloudformation")
    events = ctx.client("events")

    name = ctx.unique_name("sim2real-xsvc-auth-")[:64]
    params = [{"ParameterKey": "Secret", "ParameterValue": uuid.uuid4().hex}]
    stack_tags = [{"Key": "sim2real", "Value": CHECK}]

    stack_id = cfn.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-authswitch-"),
        TemplateBody=_template(name, "API_KEY", "key"), Parameters=params, Tags=stack_tags,
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _drop_stack(cfn, sid))
    status = _wait_done(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"the API_KEY connection stack must create, got {status!r}"
    before = _auth_view(events, name)
    arn = before[0]
    assert before == (arn, "API_KEY", _KEY_HEADER, None), (
        f"expected an API_KEY connection keyed on {_KEY_HEADER!r}, got {before!r}"
    )

    # Break one thing: the type moves to BASIC but the parameters stay those of API_KEY.
    cfn.update_stack(
        StackName=stack_id, TemplateBody=_template(name, "BASIC", "key"),
        Parameters=params, Tags=stack_tags,
    )
    status = _wait_done(cfn, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"BASIC without BasicAuthParameters must be refused and rolled back, got {status!r}"
    )
    after = _auth_view(events, name)
    assert after == before, f"the refused update must leave the connection as {before!r}, got {after!r}"

    # Restore: the same switch carrying the parameters BASIC needs applies on the same connection.
    cfn.update_stack(
        StackName=stack_id, TemplateBody=_template(name, "BASIC", "basic"),
        Parameters=params, Tags=stack_tags,
    )
    status = _wait_done(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"BASIC with BasicAuthParameters must apply, got {status!r}"
    switched = _auth_view(events, name)
    assert switched == (arn, "BASIC", None, _USER), (
        f"expected the same connection switched to BASIC for {_USER!r}, got {switched!r}"
    )

    _drop_stack(cfn, stack_id)
    got = _code_and_message(lambda: events.describe_connection(Name=name))
    expected = ("ResourceNotFoundException", f"Failed to describe the connection(s). Connection '{name}' does not exist.")
    assert got == expected, f"the stack delete must remove the connection, expected {expected!r}, got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
