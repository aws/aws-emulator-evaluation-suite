"""deploy-cfn-authorizer-id-assigned-by-service-and-stable-across-update."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-authorizer-id-assigned-by-service-and-stable-across-update"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation", "cognito-idp"]

_TERMINAL = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _template(base: str, authorizer_name: str) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Pool": {
                "Type": "AWS::Cognito::UserPool",
                "Properties": {
                    "UserPoolName": f"{base}-pool",
                    "UserPoolTags": {"sim2real": CHECK},
                },
            },
            "Api": {
                "Type": "AWS::ApiGateway::RestApi",
                "Properties": {
                    "Name": f"{base}-api",
                    "EndpointConfiguration": {"Types": ["REGIONAL"]},
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            },
            "Auth": {
                "Type": "AWS::ApiGateway::Authorizer",
                "Properties": {
                    "RestApiId": {"Ref": "Api"},
                    "Name": authorizer_name,
                    "Type": "COGNITO_USER_POOLS",
                    "IdentitySource": "method.request.header.Authorization",
                    "ProviderARNs": [{"Fn::GetAtt": ["Pool", "Arn"]}],
                },
            },
        },
        "Outputs": {
            "AuthorizerId": {"Value": {"Fn::GetAtt": ["Auth", "AuthorizerId"]}},
            "PoolArn": {"Value": {"Fn::GetAtt": ["Pool", "Arn"]}},
        },
    })


def _settled(cfn, stack: str) -> dict:
    """The stack description once its status is terminal."""
    end = time.monotonic() + 600
    while True:
        desc = cfn.describe_stacks(StackName=stack)["Stacks"][0]
        if desc["StackStatus"] in _TERMINAL:
            return desc
        if time.monotonic() > end:
            raise AssertionError(f"stack still {desc['StackStatus']!r} after 600 s")
        time.sleep(5)


def _outputs(desc: dict) -> dict:
    return {o["OutputKey"]: o["OutputValue"] for o in desc.get("Outputs", [])}


def _stack_gone(cfn, stack: str) -> None:
    """Delete the stack; return once it is no longer described, raise on DELETE_FAILED."""
    cfn.delete_stack(StackName=stack)
    end = time.monotonic() + 600
    while True:
        try:
            status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationError":
                return
            raise
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > end:
            raise AssertionError(f"stack delete reached {status!r}")
        time.sleep(5)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got {type(result).__name__}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Fn::GetAtt AuthorizerId returns the id API Gateway minted for the stack's authorizer, and
    an in-place Name update keeps that id while the authorizer stays bound to the stack's pool.
    """
    cfn = ctx.client("cloudformation")
    apigw = ctx.client("apigateway")
    idp = ctx.client("cognito-idp")
    stack = ctx.unique_name("sim2real-xsvc-authid-")

    cfn.create_stack(
        StackName=stack,
        TemplateBody=_template(stack, "sim2real-first"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _stack_gone(cfn, stack))
    desc = _settled(cfn, stack)
    assert desc["StackStatus"] == "CREATE_COMPLETE", f"create settled at {desc['StackStatus']!r}"

    out = _outputs(desc)
    auth_id = out["AuthorizerId"]
    api_id = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="Api")[
        "StackResourceDetail"]["PhysicalResourceId"]
    pool_id = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="Pool")[
        "StackResourceDetail"]["PhysicalResourceId"]
    pool_arn = idp.describe_user_pool(UserPoolId=pool_id)["UserPool"]["Arn"]
    assert out["PoolArn"] == pool_arn, "the pool Arn output differs from DescribeUserPool's Arn"

    listed = {a["id"]: a for a in apigw.get_authorizers(restApiId=api_id)["items"]}
    assert set(listed) == {auth_id}, (
        f"authorizers on the API: {len(listed)}; GetAtt id listed: {auth_id in listed}"
    )
    first = listed[auth_id]
    seen = (first["name"], first["type"], first.get("providerARNs"))
    assert seen == ("sim2real-first", "COGNITO_USER_POOLS", [pool_arn]), (
        f"authorizer after create: name/type {seen[:2]!r}, providers match {seen[2] == [pool_arn]}"
    )

    cfn.update_stack(StackName=stack, TemplateBody=_template(stack, "sim2real-second"))
    desc = _settled(cfn, stack)
    assert desc["StackStatus"] == "UPDATE_COMPLETE", f"update settled at {desc['StackStatus']!r}"
    assert _outputs(desc)["AuthorizerId"] == auth_id, "the Name update changed the AuthorizerId"

    renamed = apigw.get_authorizer(restApiId=api_id, authorizerId=auth_id)
    seen = (renamed["name"], renamed["type"], renamed.get("providerARNs"))
    assert seen == ("sim2real-second", "COGNITO_USER_POOLS", [pool_arn]), (
        f"authorizer after update: name/type {seen[:2]!r}, providers match {seen[2] == [pool_arn]}"
    )
    ids = [a["id"] for a in apigw.get_authorizers(restApiId=api_id)["items"]]
    assert ids == [auth_id], f"authorizer count after the update: {len(ids)}"

    _stack_gone(cfn, stack)
    got = _refusal(lambda: idp.describe_user_pool(UserPoolId=pool_id))
    assert got == ("ResourceNotFoundException", f"User pool {pool_id} does not exist."), (
        f"reading the pool after the stack delete returned {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
