"""deploy-cfn-authorizer-template-id-ignored-service-assigns-its-own."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-authorizer-template-id-ignored-service-assigns-its-own"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]

#: Bounds on the waits; each only stops a hung stack or a stage that never serves.
_STACK_CAP_S = 600.0
_SERVE_CAP_S = 90.0
_POLL_S = 2.0

#: Ids the template tries to impose on the read-only AuthorizerId, at create and at update.
_IMPOSED_AT_CREATE = "zz9q7k"
_IMPOSED_AT_UPDATE = "yy8p6j"
_MINTED_ID = re.compile(r"^[a-z0-9]{6}$")
_STAGE = "live"
_NOT_FOUND = ("NotFoundException", "Invalid Authorizer identifier specified")


def _template(tag: str, gate_name: str, imposed: str) -> str:
    """A Cognito-guarded GET on the root and an open GET on /open, deployed to one stage."""
    mock = {
        "Type": "MOCK",
        "RequestTemplates": {"application/json": '{"statusCode": 200}'},
        "IntegrationResponses": [
            {"StatusCode": "200", "ResponseTemplates": {"application/json": '{"served": "yes"}'}}
        ],
    }
    root = {"Fn::GetAtt": ["Api", "RootResourceId"]}
    resources = {
        "Users": {"Type": "AWS::Cognito::UserPool", "Properties": {"UserPoolName": tag}},
        "Api": {
            "Type": "AWS::ApiGateway::RestApi",
            "Properties": {
                "Name": tag,
                "EndpointConfiguration": {"Types": ["REGIONAL"]},
                "Tags": [{"Key": "sim2real", "Value": tag}],
            },
        },
        "Gate": {
            "Type": "AWS::ApiGateway::Authorizer",
            "Properties": {
                "RestApiId": {"Ref": "Api"},
                "AuthorizerId": imposed,
                "Name": gate_name,
                "Type": "COGNITO_USER_POOLS",
                "IdentitySource": "method.request.header.Authorization",
                "ProviderARNs": [{"Fn::GetAtt": ["Users", "Arn"]}],
            },
        },
        "Guarded": {
            "Type": "AWS::ApiGateway::Method",
            "Properties": {
                "RestApiId": {"Ref": "Api"},
                "ResourceId": root,
                "HttpMethod": "GET",
                "AuthorizationType": "COGNITO_USER_POOLS",
                "AuthorizerId": {"Fn::GetAtt": ["Gate", "AuthorizerId"]},
                "Integration": mock,
                "MethodResponses": [{"StatusCode": "200"}],
            },
        },
        "OpenPath": {
            "Type": "AWS::ApiGateway::Resource",
            "Properties": {"RestApiId": {"Ref": "Api"}, "ParentId": root, "PathPart": "open"},
        },
        "Open": {
            "Type": "AWS::ApiGateway::Method",
            "Properties": {
                "RestApiId": {"Ref": "Api"},
                "ResourceId": {"Ref": "OpenPath"},
                "HttpMethod": "GET",
                "AuthorizationType": "NONE",
                "Integration": mock,
                "MethodResponses": [{"StatusCode": "200"}],
            },
        },
        "Release": {
            "Type": "AWS::ApiGateway::Deployment",
            "DependsOn": ["Guarded", "Open"],
            "Properties": {"RestApiId": {"Ref": "Api"}, "StageName": _STAGE},
        },
    }
    outputs = {
        "ApiId": {"Value": {"Ref": "Api"}},
        "RootId": {"Value": root},
        "GateRef": {"Value": {"Ref": "Gate"}},
        "GateAttr": {"Value": {"Fn::GetAtt": ["Gate", "AuthorizerId"]}},
        "UsersArn": {"Value": {"Fn::GetAtt": ["Users", "Arn"]}},
    }
    return json.dumps(
        {"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources, "Outputs": outputs}
    )


def _settle(cfn, stack_id: str) -> str:
    """Read the stack until its status leaves every *_IN_PROGRESS value; raise past the cap."""
    end = time.monotonic() + _STACK_CAP_S
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > end:
            raise AssertionError(f"stack still {status!r} after {_STACK_CAP_S:.0f}s")
        time.sleep(_POLL_S)


def _drop_stack(cfn, stack_id: str) -> None:
    """Delete the stack by id and require DELETE_COMPLETE; a DELETE_FAILED raises."""
    status = _settle(cfn, stack_id)
    if status != "DELETE_COMPLETE":
        cfn.delete_stack(StackName=stack_id)
        status = _settle(cfn, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack teardown ended {status!r}")


def _outputs(cfn, stack_id: str) -> dict:
    stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def _served(ctx, url: str, want: int) -> str:
    """Poll ``url`` until it answers ``want``; a stage just deployed may take a moment to serve."""
    end = time.monotonic() + _SERVE_CAP_S
    while True:
        resp = requests.get(url, timeout=30, verify=ctx.http_verify)
        if resp.status_code == want:
            return resp.text
        if time.monotonic() > end:
            raise AssertionError(
                f"{url} answered {resp.status_code} {resp.text[:120]!r}, expected {want}"
            )
        time.sleep(_POLL_S)


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises naming what came back."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {got!r}")


def _gates(apigw, api_id: str) -> list:
    return sorted((a["id"], a["name"]) for a in apigw.get_authorizers(restApiId=api_id)["items"])


@tags(
    "axis:happy-path",
    "cap:c3",
    "cap:c7",
    "concern:deploy",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """A template value for the read-only AuthorizerId is ignored at create and at update: the
    authorizer keeps the id API Gateway assigned, which Ref and Fn::GetAtt return and which guards
    the bound method, and the imposed ids name no authorizer.
    """
    cfn = ctx.client("cloudformation")
    apigw = ctx.client("apigateway")
    tag = ctx.unique_name("sim2real-xsvc-gateid-")
    first_name, second_name = f"{tag}-a", f"{tag}-b"

    stack_id = cfn.create_stack(
        StackName=tag,
        TemplateBody=_template(tag, first_name, _IMPOSED_AT_CREATE),
        Tags=[{"Key": "sim2real", "Value": tag}],
    )["StackId"]
    ctx.on_cleanup(lambda: _drop_stack(cfn, stack_id))
    status = _settle(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"stack imposing an AuthorizerId ended {status!r}"

    out = _outputs(cfn, stack_id)
    api_id, gate_id = out["ApiId"], out["GateAttr"]
    assert out["GateRef"] == gate_id, "Ref and Fn::GetAtt AuthorizerId name different authorizers"
    assert gate_id != _IMPOSED_AT_CREATE, "GetAtt AuthorizerId returned the template's own value"
    assert _MINTED_ID.match(gate_id), f"GetAtt AuthorizerId is not an authorizer id: {gate_id!r}"
    gate = apigw.get_authorizer(restApiId=api_id, authorizerId=gate_id)
    seen = (gate["name"], gate["type"], gate["providerARNs"] == [out["UsersArn"]])
    assert seen == (first_name, "COGNITO_USER_POOLS", True), (
        f"the GetAtt authorizer reads (name, type, providers are the pool) = {seen!r}"
    )
    assert _gates(apigw, api_id) == [(gate_id, first_name)], (
        f"authorizers on the API: {len(_gates(apigw, api_id))}, expected the one minted id"
    )
    got = _refusal(lambda: apigw.get_authorizer(restApiId=api_id, authorizerId=_IMPOSED_AT_CREATE))
    assert got == _NOT_FOUND, f"reading the id imposed at create gave {got!r}, expected {_NOT_FOUND!r}"
    guarded = apigw.get_method(restApiId=api_id, resourceId=out["RootId"], httpMethod="GET")
    assert guarded.get("authorizerId") == gate_id, "the root GET is not bound to the minted id"

    base = ctx.api_url(api_id, _STAGE)
    opened = _served(ctx, f"{base}/open", 200)
    assert json.loads(opened) == {"served": "yes"}, f"the open method served {opened[:120]!r}"
    denied = _served(ctx, f"{base}/", 401)
    assert json.loads(denied) == {"message": "Unauthorized"}, (
        f"a token-less GET on the guarded root answered {denied[:120]!r}"
    )

    cfn.update_stack(
        StackName=stack_id, TemplateBody=_template(tag, second_name, _IMPOSED_AT_UPDATE)
    )
    status = _settle(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"update renaming and re-imposing the id ended {status!r}"
    assert _outputs(cfn, stack_id)["GateAttr"] == gate_id, "the update changed GetAtt AuthorizerId"
    after = _gates(apigw, api_id)
    assert after == [(gate_id, second_name)], (
        f"after the update the authorizers are (same id, name) = "
        f"{[(i == gate_id, n) for i, n in after]!r}, expected [(True, {second_name!r})]"
    )
    got = _refusal(lambda: apigw.get_authorizer(restApiId=api_id, authorizerId=_IMPOSED_AT_UPDATE))
    assert got == _NOT_FOUND, f"reading the id imposed at update gave {got!r}, expected {_NOT_FOUND!r}"
    denied = _served(ctx, f"{base}/", 401)
    assert json.loads(denied) == {"message": "Unauthorized"}, (
        f"after the update the guarded root answered {denied[:120]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
