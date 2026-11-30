"""deploy-apigatewayv2-cfn-deployment-apiid-change-replaces-the-deployment."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-apigatewayv2-cfn-deployment-apiid-change-replaces-the-deployment"
GROUP = "deploy"
SERVICES = ["apigatewayv2", "cloudformation"]

_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})


def _settle(cfn, stack_id, settled=_SETTLED, limit_s=420.0):
    """Poll the stack every 3 s until its status is one of ``settled``; return that status."""
    give_up = time.monotonic() + limit_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in settled:
            return status
        if time.monotonic() > give_up:
            raise AssertionError(f"stack still {status!r} after {limit_s:.0f}s")
        time.sleep(3)


def _remove_stack(cfn, name, holder):
    """Delete the stack named ``name`` and wait for DELETE_COMPLETE; raise on any other end.

    A name CloudFormation never accepted has nothing to delete.
    """
    stack_id = holder.get("id")
    if stack_id is None:
        try:
            stack_id = cfn.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err["Message"]) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status != "DELETE_IN_PROGRESS":
        _settle(cfn, stack_id)
    cfn.delete_stack(StackName=stack_id)
    status = _settle(cfn, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"})
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _launch(ctx, cfn, name, body, **extra):
    """CreateStack tagged sim2real=<name>, its delete registered before the call is sent."""
    holder = {}
    ctx.on_cleanup(lambda: _remove_stack(cfn, name, holder))
    holder["id"] = cfn.create_stack(
        StackName=name, TemplateBody=body, Tags=[{"Key": "sim2real", "Value": name}], **extra
    )["StackId"]
    return holder["id"]


def _outputs(cfn, stack_id):
    stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def _failed_resources(cfn, stack_id):
    """(logical id, status) of every resource event that ended in a failure, for messages."""
    pages = cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id)
    return [(e["LogicalResourceId"], e["ResourceStatus"]) for p in pages
            for e in p["StackEvents"] if e["ResourceStatus"].endswith("_FAILED")]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails, naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got {result!r}")


def _socket(name, suffix):
    """A WebSocket API named ``name`` with one MOCK-backed $default route, keyed by ``suffix``."""
    return {
        f"Socket{suffix}": {
            "Type": "AWS::ApiGatewayV2::Api",
            "Properties": {
                "Name": name,
                "ProtocolType": "WEBSOCKET",
                "RouteSelectionExpression": "$request.body.action",
            },
        },
        f"Canned{suffix}": {
            "Type": "AWS::ApiGatewayV2::Integration",
            "Properties": {
                "ApiId": {"Ref": f"Socket{suffix}"},
                "IntegrationType": "MOCK",
                "RequestTemplates": {"$default": "{\"statusCode\": 200}"},
                "TemplateSelectionExpression": "\\$default",
            },
        },
        f"Fallback{suffix}": {
            "Type": "AWS::ApiGatewayV2::Route",
            "Properties": {
                "ApiId": {"Ref": f"Socket{suffix}"},
                "RouteKey": "$default",
                "Target": {"Fn::Sub": f"integrations/${{Canned{suffix}}}"},
            },
        },
    }


def _body(left_name, right_name):
    """Two WebSocket APIs and one Deployment whose ApiId the Side parameter chooses."""
    resources = {**_socket(left_name, "Left"), **_socket(right_name, "Right")}
    resources["Snapshot"] = {
        "Type": "AWS::ApiGatewayV2::Deployment",
        "DependsOn": ["FallbackLeft", "FallbackRight"],
        "Properties": {
            "ApiId": {"Fn::If": ["OnRight", {"Ref": "SocketRight"}, {"Ref": "SocketLeft"}]},
        },
    }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Side": {"Type": "String", "AllowedValues": ["left", "right"]}},
        "Conditions": {"OnRight": {"Fn::Equals": [{"Ref": "Side"}, "right"]}},
        "Resources": resources,
        "Outputs": {
            "LeftApi": {"Value": {"Ref": "SocketLeft"}},
            "RightApi": {"Value": {"Ref": "SocketRight"}},
            "SnapshotId": {"Value": {"Fn::GetAtt": ["Snapshot", "DeploymentId"]}},
        },
    })


def _ids(agw, api_id):
    return sorted(d["DeploymentId"] for d in agw.get_deployments(ApiId=api_id)["Items"])


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ApiId of an ApiGatewayV2 Deployment is create-only: pointing it at another API replaces
    the resource, so a new deployment id lives on the new API and the old one is deleted.
    """
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    agw = ctx.client("apigatewayv2")
    body = _body(ctx.unique_name("sim2real-xsvc-depmv-l-"), ctx.unique_name("sim2real-xsvc-depmv-r-"))

    stack_id = _launch(ctx, cfn, ctx.unique_name("sim2real-xsvc-depmv-stk-"), body,
                       Parameters=[{"ParameterKey": "Side", "ParameterValue": "left"}])
    status = _settle(cfn, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"create ended {status!r}; failed resources {_failed_resources(cfn, stack_id)!r}"
    )
    out = _outputs(cfn, stack_id)
    left, right, old_id = out["LeftApi"], out["RightApi"], out["SnapshotId"]
    assert _ids(agw, left) == [old_id], f"left API holds {_ids(agw, left)!r}, expected the GetAtt id"
    assert _ids(agw, right) == [], f"right API already holds {_ids(agw, right)!r}"

    cfn.update_stack(StackName=stack_id, UsePreviousTemplate=True,
                     Parameters=[{"ParameterKey": "Side", "ParameterValue": "right"}])
    status = _settle(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}; failed resources {_failed_resources(cfn, stack_id)!r}"
    )
    new_id = _outputs(cfn, stack_id)["SnapshotId"]
    assert new_id != old_id, f"moving ApiId kept DeploymentId {old_id!r}: no replacement happened"
    assert _ids(agw, right) == [new_id], (
        f"right API holds {_ids(agw, right)!r} after the move, expected only the new id"
    )
    physical = cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Snapshot"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == new_id, f"physical id {physical!r} is not the replacement {new_id!r}"

    # The replaced deployment is removed in the update's cleanup phase, before UPDATE_COMPLETE.
    assert _ids(agw, left) == [], f"left API still holds {_ids(agw, left)!r} after the move"
    got = _refusal(lambda: agw.get_deployment(ApiId=left, DeploymentId=old_id))
    assert got == ("NotFoundException", "Invalid Deployment identifier specified"), (
        f"reading the replaced deployment gave {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
