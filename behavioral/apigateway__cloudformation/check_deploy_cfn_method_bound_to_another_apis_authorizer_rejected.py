"""deploy-cfn-method-bound-to-another-apis-authorizer-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-method-bound-to-another-apis-authorizer-rejected"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]

#: Bounds on the waits; each only stops a hung stack or a stage that never serves.
_STACK_CAP_S = 600.0
_SERVE_CAP_S = 90.0
_POLL_S = 2.0

_STAGE = "edge"


def _cognito_gate(api: str, name: str) -> dict:
    return {
        "Type": "AWS::ApiGateway::Authorizer",
        "Properties": {
            "RestApiId": {"Ref": api},
            "Name": name,
            "Type": "COGNITO_USER_POOLS",
            "IdentitySource": "method.request.header.Authorization",
            "ProviderARNs": [{"Fn::GetAtt": ["Users", "Arn"]}],
        },
    }


def _template(tag: str, bind: str | None) -> str:
    """Two REST APIs with a Cognito authorizer each; Front's root GET is open or bound to *bind*.

    The deployment's logical id follows the binding, so a binding that applies is served anew.
    """
    method = {
        "RestApiId": {"Ref": "Front"},
        "ResourceId": {"Fn::GetAtt": ["Front", "RootResourceId"]},
        "HttpMethod": "GET",
        "AuthorizationType": "NONE",
        "Integration": {
            "Type": "MOCK",
            "RequestTemplates": {"application/json": '{"statusCode": 200}'},
            "IntegrationResponses": [
                {"StatusCode": "200", "ResponseTemplates": {"application/json": '{"front": 1}'}}
            ],
        },
        "MethodResponses": [{"StatusCode": "200"}],
    }
    if bind is not None:
        method["AuthorizationType"] = "COGNITO_USER_POOLS"
        method["AuthorizerId"] = {"Ref": bind}
    release = f"Release{bind or 'Open'}"
    resources = {
        "Users": {"Type": "AWS::Cognito::UserPool", "Properties": {"UserPoolName": tag}},
        "Back": {
            "Type": "AWS::ApiGateway::RestApi",
            "Properties": {
                "Name": f"{tag}-back",
                "EndpointConfiguration": {"Types": ["REGIONAL"]},
                "Tags": [{"Key": "sim2real", "Value": tag}],
            },
        },
        "Front": {
            "Type": "AWS::ApiGateway::RestApi",
            "Properties": {
                "Name": f"{tag}-front",
                "EndpointConfiguration": {"Types": ["REGIONAL"]},
                "Tags": [{"Key": "sim2real", "Value": tag}],
            },
        },
        "BackGate": _cognito_gate("Back", f"{tag}-back-gate"),
        "FrontGate": _cognito_gate("Front", f"{tag}-front-gate"),
        "Entry": {"Type": "AWS::ApiGateway::Method", "Properties": method},
        release: {
            "Type": "AWS::ApiGateway::Deployment",
            "DependsOn": ["Entry"],
            "Properties": {"RestApiId": {"Ref": "Front"}},
        },
        "Stage": {
            "Type": "AWS::ApiGateway::Stage",
            "Properties": {
                "RestApiId": {"Ref": "Front"},
                "StageName": _STAGE,
                "DeploymentId": {"Ref": release},
            },
        },
    }
    outputs = {
        "FrontId": {"Value": {"Ref": "Front"}},
        "BackId": {"Value": {"Ref": "Back"}},
        "RootId": {"Value": {"Fn::GetAtt": ["Front", "RootResourceId"]}},
        "BackGateId": {"Value": {"Ref": "BackGate"}},
        "FrontGateId": {"Value": {"Ref": "FrontGate"}},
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


def _events(cfn, stack_id: str) -> list:
    """Every event of the stack, newest first, as the service lists them."""
    rows = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        rows.extend(page["StackEvents"])
    return rows


def _entry_states(cfn, stack_id: str, seen: set) -> list:
    """Statuses of the Entry method's events whose ids are not in ``seen``, oldest first."""
    rows = [
        ev["ResourceStatus"]
        for ev in _events(cfn, stack_id)
        if ev["LogicalResourceId"] == "Entry" and ev["EventId"] not in seen
    ]
    return rows[::-1]


def _patch_gate(apigw, out: dict, gate_id: str) -> dict:
    """Bind the front root GET to ``gate_id`` as a Cognito authorizer in one UpdateMethod call."""
    return apigw.update_method(
        restApiId=out["FrontId"],
        resourceId=out["RootId"],
        httpMethod="GET",
        patchOperations=[
            {"op": "replace", "path": "/authorizationType", "value": "COGNITO_USER_POOLS"},
            {"op": "replace", "path": "/authorizerId", "value": gate_id},
        ],
    )


def _refusal(call) -> tuple:
    """Run ``call`` and return its (code, message); an accepted call raises."""
    try:
        call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError("the call was accepted, expected a refusal")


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


def _binding(apigw, out: dict) -> tuple:
    m = apigw.get_method(restApiId=out["FrontId"], resourceId=out["RootId"], httpMethod="GET")
    return m["authorizationType"], m.get("authorizerId")


@tags(
    "axis:rejection",
    "cap:c3",
    "cap:c7",
    "concern:deploy",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """Binding a method to another REST API's authorizer is refused by UpdateMethod and by a
    rolled-back stack update, leaving the method open and served; its own API's authorizer
    binds either way, and the redeployed stage then refuses a token-less call.
    """
    cfn = ctx.client("cloudformation")
    apigw = ctx.client("apigateway")
    tag = ctx.unique_name("sim2real-xsvc-crossgate-")

    stack_id = cfn.create_stack(
        StackName=tag,
        TemplateBody=_template(tag, None),
        Tags=[{"Key": "sim2real", "Value": tag}],
    )["StackId"]
    ctx.on_cleanup(lambda: _drop_stack(cfn, stack_id))
    status = _settle(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"control stack ended {status!r}"
    out = _outputs(cfn, stack_id)
    assert out["BackGateId"] != out["FrontGateId"], "the two APIs' authorizers share one id"
    assert _binding(apigw, out) == ("NONE", None), f"the open method reads {_binding(apigw, out)!r}"
    front_url = f"{ctx.api_url(out['FrontId'], _STAGE)}/"
    body = _served(ctx, front_url, 200)
    assert json.loads(body) == {"front": 1}, f"the open method served {body[:120]!r}"

    got = _refusal(lambda: _patch_gate(apigw, out, out["BackGateId"]))
    assert got == (
        "BadRequestException",
        "Invalid authorizer ID specified. Setting the authorization type to CUSTOM or "
        "COGNITO_USER_POOLS requires a valid authorizer.",
    ), f"binding the method directly to the other API's authorizer answered {got!r}"
    assert _binding(apigw, out) == ("NONE", None), (
        f"after the refused patch the method reads {_binding(apigw, out)!r}, expected it still open"
    )

    seen = {ev["EventId"] for ev in _events(cfn, stack_id)}
    cfn.update_stack(StackName=stack_id, TemplateBody=_template(tag, "BackGate"))
    status = _settle(cfn, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"binding the method to the other API's authorizer ended {status!r}"
    )
    states = _entry_states(cfn, stack_id, seen)
    assert "UPDATE_FAILED" in states, f"the Entry method went through {states!r}, expected UPDATE_FAILED"
    assert _binding(apigw, out) == ("NONE", None), (
        f"after the rollback the method reads {_binding(apigw, out)!r}, expected it still open"
    )
    back_ids = [a["id"] for a in apigw.get_authorizers(restApiId=out["FrontId"])["items"]]
    assert back_ids == [out["FrontGateId"]], (
        f"the front API holds {len(back_ids)} authorizer(s); its own present: "
        f"{out['FrontGateId'] in back_ids}, the other API's present: {out['BackGateId'] in back_ids}"
    )
    body = _served(ctx, front_url, 200)
    assert json.loads(body) == {"front": 1}, f"after the rollback the method served {body[:120]!r}"

    cfn.update_stack(StackName=stack_id, TemplateBody=_template(tag, "FrontGate"))
    status = _settle(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", f"binding the method to its own API's authorizer ended {status!r}"
    assert _binding(apigw, out) == ("COGNITO_USER_POOLS", out["FrontGateId"]), (
        "the method is not bound to its own API's authorizer after the update"
    )
    denied = _served(ctx, front_url, 401)
    assert json.loads(denied) == {"message": "Unauthorized"}, (
        f"the redeployed guarded method answered {denied[:120]!r}"
    )

    bound = _patch_gate(apigw, out, out["FrontGateId"])
    assert (bound["authorizationType"], bound.get("authorizerId")) == (
        "COGNITO_USER_POOLS",
        out["FrontGateId"],
    ), "the same patch naming the method's own API's authorizer did not bind it"
    assert _binding(apigw, out) == ("COGNITO_USER_POOLS", out["FrontGateId"]), (
        "a read after the accepted patch does not show the own API's authorizer"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
