"""deploy-cfn-authorizer-id-patch-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-authorizer-id-patch-rejected"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation", "cognito-idp"]

_ENDS = (
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
)


def _stack_json(prefix: str) -> str:
    """A user pool, a REGIONAL API and a Cognito authorizer whose id is exported."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Users": {
                "Type": "AWS::Cognito::UserPool",
                "Properties": {"UserPoolName": f"{prefix}-users", "UserPoolTags": {"sim2real": CHECK}},
            },
            "Front": {
                "Type": "AWS::ApiGateway::RestApi",
                "Properties": {
                    "Name": f"{prefix}-front",
                    "EndpointConfiguration": {"Types": ["REGIONAL"]},
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            },
            "Gate": {
                "Type": "AWS::ApiGateway::Authorizer",
                "Properties": {
                    "RestApiId": {"Ref": "Front"},
                    "Name": "sim2real-gate",
                    "Type": "COGNITO_USER_POOLS",
                    "IdentitySource": "method.request.header.Authorization",
                    "ProviderARNs": [{"Fn::GetAtt": ["Users", "Arn"]}],
                },
            },
        },
        "Outputs": {"GateId": {"Value": {"Fn::GetAtt": ["Gate", "AuthorizerId"]}}},
    })


def _final(cfn, stack: str) -> dict:
    cutoff = time.monotonic() + 600
    while True:
        desc = cfn.describe_stacks(StackName=stack)["Stacks"][0]
        if desc["StackStatus"] in _ENDS:
            return desc
        if time.monotonic() > cutoff:
            raise AssertionError(f"stack never settled: {desc['StackStatus']!r}")
        time.sleep(5)


def _delete(cfn, stack: str) -> None:
    """DeleteStack, polled until DescribeStacks reports it gone; anything else raises."""
    cfn.delete_stack(StackName=stack)
    cutoff = time.monotonic() + 600
    while True:
        try:
            status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ValidationError":
                raise
            return
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > cutoff:
            raise AssertionError(f"stack delete ended {status!r}")
        time.sleep(5)


def _rejection(fn) -> tuple[str, str]:
    """(code, message) ``fn`` fails with; a call that succeeds raises."""
    try:
        value = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the patch was accepted: {sorted(value)!r}")


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """The id of a stack's authorizer is service-assigned: a patch replacing it is refused and
    the id Fn::GetAtt exported keeps resolving, while a patch of its name is accepted.
    """
    cfn = ctx.client("cloudformation")
    apigw = ctx.client("apigateway")
    stack = ctx.unique_name("sim2real-xsvc-authpatch-")

    cfn.create_stack(
        StackName=stack, TemplateBody=_stack_json(stack), Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(lambda: _delete(cfn, stack))
    desc = _final(cfn, stack)
    assert desc["StackStatus"] == "CREATE_COMPLETE", f"create ended {desc['StackStatus']!r}"
    gate_id = {o["OutputKey"]: o["OutputValue"] for o in desc["Outputs"]}["GateId"]
    api_id = cfn.describe_stack_resource(StackName=stack, LogicalResourceId="Front")[
        "StackResourceDetail"]["PhysicalResourceId"]

    renamed = apigw.update_authorizer(
        restApiId=api_id, authorizerId=gate_id,
        patchOperations=[{"op": "replace", "path": "/name", "value": "sim2real-gate-renamed"}],
    )
    assert renamed["name"] == "sim2real-gate-renamed", f"name patch returned {renamed['name']!r}"

    forced = "sim2real0"
    got = _rejection(lambda: apigw.update_authorizer(
        restApiId=api_id, authorizerId=gate_id,
        patchOperations=[{"op": "replace", "path": "/id", "value": forced}],
    ))
    patchable = (
        "/name, /type, /authType, /authorizerUri, /authorizerCredentials, /identitySource, "
        "/identityValidationExpression, /authorizerResultTtlInSeconds"
    )
    expected = (
        "BadRequestException",
        f"Invalid patch path  '/id' specified for op 'replace'. Must be one of: [{patchable}]",
    )
    assert got == expected, (
        f"patching the authorizer id returned {got!r}"
    )

    ids = [a["id"] for a in apigw.get_authorizers(restApiId=api_id)["items"]]
    assert ids == [gate_id], f"authorizer ids after the refused patch: {len(ids)} listed"
    kept = apigw.get_authorizer(restApiId=api_id, authorizerId=gate_id)
    assert kept["name"] == "sim2real-gate-renamed", f"authorizer name now {kept['name']!r}"
    got = _rejection(lambda: apigw.get_authorizer(restApiId=api_id, authorizerId=forced))
    assert got == ("NotFoundException", "Invalid Authorizer identifier specified"), (
        f"reading the id the patch asked for returned {got!r}"
    )

    _delete(cfn, stack)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
