"""deploy-cfn-apigateway-authorizer-rest-api-move-replaces-authorizer."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-apigateway-authorizer-rest-api-move-replaces-authorizer"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation", "cognito-idp"]

_AUTH = "PoolGate"


def _estate(prefix: str, host_api: str) -> str:
    def api(suffix: str) -> dict:
        return {
            "Type": "AWS::ApiGateway::RestApi",
            "Properties": {
                "Name": f"{prefix}-{suffix}",
                "EndpointConfiguration": {"Types": ["REGIONAL"]},
                "Tags": [{"Key": "sim2real", "Value": CHECK}],
            },
        }

    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "Pool": {
                    "Type": "AWS::Cognito::UserPool",
                    "Properties": {"UserPoolName": prefix, "UserPoolTags": {"sim2real": CHECK}},
                },
                "FirstApi": api("first"),
                "SecondApi": api("second"),
                _AUTH: {
                    "Type": "AWS::ApiGateway::Authorizer",
                    "Properties": {
                        "Name": f"{prefix}-gate",
                        "Type": "COGNITO_USER_POOLS",
                        "IdentitySource": "method.request.header.Authorization",
                        "ProviderARNs": [{"Fn::GetAtt": ["Pool", "Arn"]}],
                        "RestApiId": {"Ref": host_api},
                    },
                },
            },
            "Outputs": {
                "First": {"Value": {"Ref": "FirstApi"}},
                "Second": {"Value": {"Ref": "SecondApi"}},
                "PoolArn": {"Value": {"Fn::GetAtt": ["Pool", "Arn"]}},
            },
        }
    )


def _wait_terminal(cfn, stack: str) -> str:
    """Poll until the stack status has no *_IN_PROGRESS suffix and return it."""
    deadline = time.monotonic() + 400
    while time.monotonic() < deadline:
        status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        time.sleep(4)
    raise AssertionError(f"stack {stack} did not reach a terminal status; last {status!r}")


def _delete(cfn, stack: str) -> None:
    """Delete the stack and wait until DescribeStacks no longer finds it."""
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
            raise AssertionError(f"stack {stack} is DELETE_FAILED")
        time.sleep(4)
    raise AssertionError(f"stack {stack} still exists after the delete wait")


def _auth_id(cfn, stack: str) -> str:
    row = cfn.describe_stack_resource(StackName=stack, LogicalResourceId=_AUTH)
    return row["StackResourceDetail"]["PhysicalResourceId"]


def _names_on(apigw, api_id: str) -> set:
    return {a["name"] for a in apigw.get_authorizers(restApiId=api_id, limit=500)["items"]}


def _rejection(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` raises; success raises instead."""
    try:
        res = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call succeeded with {res!r}")


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """RestApiId is create-only on AWS::ApiGateway::Authorizer: pointing it at another API plans a
    replacement that builds the authorizer on the new API and removes it from the old one.
    """
    cfn = ctx.client("cloudformation")
    apigw = ctx.client("apigateway")
    stack = ctx.unique_name("sim2real-xsvc-authmove-")

    cfn.create_stack(
        StackName=stack,
        TemplateBody=_estate(stack, "FirstApi"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _delete(cfn, stack))
    status = _wait_terminal(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack create ended {status!r}"
    outputs = cfn.describe_stacks(StackName=stack)["Stacks"][0]["Outputs"]
    out = {o["OutputKey"]: o["OutputValue"] for o in outputs}
    first, second, pool_arn = out["First"], out["Second"], out["PoolArn"]
    before = _auth_id(cfn, stack)
    on_first = apigw.get_authorizer(restApiId=first, authorizerId=before)
    assert on_first["providerARNs"] == [pool_arn], "the authorizer does not name the stack's pool"

    cfn.create_change_set(
        StackName=stack, ChangeSetName="move-gate", TemplateBody=_estate(stack, "SecondApi")
    )
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        plan = cfn.describe_change_set(StackName=stack, ChangeSetName="move-gate")
        if plan["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        time.sleep(2)
    assert plan["Status"] == "CREATE_COMPLETE", f"move-gate change set ended {plan['Status']!r}"
    rows = [c["ResourceChange"] for c in plan["Changes"]]
    assert [(r["LogicalResourceId"], r["Action"], r["Replacement"]) for r in rows] == [
        (_AUTH, "Modify", "True")
    ], f"move-gate planned {[(r['LogicalResourceId'], r['Replacement']) for r in rows]!r}"
    recreated = {
        d["Target"]["Name"]: d["Target"]["RequiresRecreation"]
        for d in rows[0]["Details"]
        if d["Target"]["Attribute"] == "Properties"
    }
    assert recreated == {"RestApiId": "Always"}, f"move-gate property details {recreated!r}"

    cfn.execute_change_set(StackName=stack, ChangeSetName="move-gate")
    status = _wait_terminal(cfn, stack)
    assert status == "UPDATE_COMPLETE", f"executing move-gate left the stack {status!r}"

    after = _auth_id(cfn, stack)
    moved = apigw.get_authorizer(restApiId=second, authorizerId=after)
    assert (moved["name"], moved["type"], moved["providerARNs"]) == (
        f"{stack}-gate",
        "COGNITO_USER_POOLS",
        [pool_arn],
    ), f"authorizer on the second API reads name={moved['name']!r} type={moved['type']!r}"
    assert _names_on(apigw, first) == set(), (
        f"the first API still lists {len(_names_on(apigw, first))} authorizer(s) after the move"
    )
    got = _rejection(lambda: apigw.get_authorizer(restApiId=first, authorizerId=before))
    assert got == ("NotFoundException", "Invalid Authorizer identifier specified"), (
        f"GetAuthorizer for the original authorizer on the first API answered {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
