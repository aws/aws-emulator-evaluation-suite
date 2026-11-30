"""deploy-cfn-apigateway-authorizer-move-to-unresolved-api-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-apigateway-authorizer-move-to-unresolved-api-rejected"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation", "cognito-idp"]

_GATE = "TokenCheck"


def _stack_doc(base: str, api_ref: str) -> str:
    resources = {
        "Directory": {
            "Type": "AWS::Cognito::UserPool",
            "Properties": {"UserPoolName": f"{base}-dir", "UserPoolTags": {"sim2real": CHECK}},
        },
        _GATE: {
            "Type": "AWS::ApiGateway::Authorizer",
            "Properties": {
                "Name": f"{base}-check",
                "Type": "COGNITO_USER_POOLS",
                "IdentitySource": "method.request.header.Authorization",
                "ProviderARNs": [{"Fn::GetAtt": ["Directory", "Arn"]}],
                "RestApiId": {"Ref": api_ref},
            },
        },
    }
    for logical in ("HomeApi", "SpareApi"):
        resources[logical] = {
            "Type": "AWS::ApiGateway::RestApi",
            "Properties": {
                "Name": f"{base}-{logical.lower()}",
                "EndpointConfiguration": {"Types": ["REGIONAL"]},
                "Tags": [{"Key": "sim2real", "Value": CHECK}],
            },
        }
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": resources,
            "Outputs": {
                "Home": {"Value": {"Ref": "HomeApi"}},
                "Spare": {"Value": {"Ref": "SpareApi"}},
            },
        }
    )


def _settled(cfn, stack: str) -> str:
    """The stack's first status without an *_IN_PROGRESS suffix."""
    deadline = time.monotonic() + 400
    while time.monotonic() < deadline:
        status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        time.sleep(4)
    raise AssertionError(f"stack {stack} kept status {status!r} past the wait")


def _gone(cfn, stack: str) -> None:
    """Delete the stack, returning once DescribeStacks reports it missing."""
    cfn.delete_stack(StackName=stack)
    for _ in range(100):
        try:
            status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationError":
                return
            raise
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED":
            raise AssertionError(f"stack {stack} went DELETE_FAILED")
        time.sleep(4)
    raise AssertionError(f"stack {stack} was not deleted in time")


def _gate_id(cfn, stack: str) -> str:
    found = cfn.describe_stack_resource(StackName=stack, LogicalResourceId=_GATE)
    return found["StackResourceDetail"]["PhysicalResourceId"]


def _change_sets(cfn, stack: str) -> list:
    return [s["ChangeSetName"] for s in cfn.list_change_sets(StackName=stack)["Summaries"]]


def _denied(fn) -> tuple[str, str]:
    """(code, message) ``fn`` raises; returning normally fails the assertion."""
    try:
        value = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted and returned {value!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A plan moving an Authorizer's RestApiId to a Ref the template does not declare is refused
    when the change set is created, leaving no change set and the authorizer untouched, while
    the same move to a declared API applies.
    """
    cfn = ctx.client("cloudformation")
    apigw = ctx.client("apigateway")
    stack = ctx.unique_name("sim2real-xsvc-authref-")

    cfn.create_stack(
        StackName=stack,
        TemplateBody=_stack_doc(stack, "HomeApi"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _gone(cfn, stack))
    status = _settled(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"
    outputs = cfn.describe_stacks(StackName=stack)["Stacks"][0]["Outputs"]
    apis = {o["OutputKey"]: o["OutputValue"] for o in outputs}
    original = _gate_id(cfn, stack)

    got = _denied(
        lambda: cfn.create_change_set(
            StackName=stack, ChangeSetName="dangling", TemplateBody=_stack_doc(stack, "GhostApi")
        )
    )
    assert got == (
        "ValidationError",
        "Template format error: Unresolved resource dependencies [GhostApi] in the Resources "
        "block of the template",
    ), f"CreateChangeSet with RestApiId Ref GhostApi answered {got!r}"
    assert _change_sets(cfn, stack) == [], (
        f"the refused plan left change set(s) {_change_sets(cfn, stack)!r} on the stack"
    )
    still = apigw.get_authorizer(restApiId=apis["Home"], authorizerId=original)
    assert still["name"] == f"{stack}-check", f"the home API's authorizer reads {still['name']!r}"
    assert _gate_id(cfn, stack) == original, "the refused plan changed the authorizer's physical id"

    # Control: the same move to a declared API is planned and applied.
    cfn.create_change_set(
        StackName=stack, ChangeSetName="dangling", TemplateBody=_stack_doc(stack, "SpareApi")
    )
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        plan = cfn.describe_change_set(StackName=stack, ChangeSetName="dangling")
        if plan["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        time.sleep(2)
    assert plan["Status"] == "CREATE_COMPLETE", f"control change set ended {plan['Status']!r}"
    cfn.execute_change_set(StackName=stack, ChangeSetName="dangling")
    status = _settled(cfn, stack)
    assert status == "UPDATE_COMPLETE", f"the control move left the stack {status!r}"
    relocated = apigw.get_authorizer(restApiId=apis["Spare"], authorizerId=_gate_id(cfn, stack))
    assert relocated["name"] == f"{stack}-check", (
        f"the spare API's authorizer reads {relocated['name']!r} after the control move"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
