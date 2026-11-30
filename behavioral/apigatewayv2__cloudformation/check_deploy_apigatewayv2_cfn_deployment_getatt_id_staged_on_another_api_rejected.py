"""deploy-apigatewayv2-cfn-deployment-getatt-id-staged-on-another-api-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-apigatewayv2-cfn-deployment-getatt-id-staged-on-another-api-rejected"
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


def _body(api_name, other_name):
    """A WebSocket API with one MOCK-backed $default route, a Deployment and a Stage on it, and
    a second WebSocket API with nothing deployed."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"Note": {"Type": "String"}},
        "Resources": {
            "Socket": {
                "Type": "AWS::ApiGatewayV2::Api",
                "Properties": {
                    "Name": api_name,
                    "ProtocolType": "WEBSOCKET",
                    "RouteSelectionExpression": "$request.body.action",
                },
            },
            "Other": {
                "Type": "AWS::ApiGatewayV2::Api",
                "Properties": {
                    "Name": other_name,
                    "ProtocolType": "WEBSOCKET",
                    "RouteSelectionExpression": "$request.body.action",
                },
            },
            "Canned": {
                "Type": "AWS::ApiGatewayV2::Integration",
                "Properties": {
                    "ApiId": {"Ref": "Socket"},
                    "IntegrationType": "MOCK",
                    "RequestTemplates": {"$default": "{\"statusCode\": 200}"},
                    "TemplateSelectionExpression": "\\$default",
                },
            },
            "Fallback": {
                "Type": "AWS::ApiGatewayV2::Route",
                "Properties": {
                    "ApiId": {"Ref": "Socket"},
                    "RouteKey": "$default",
                    "Target": {"Fn::Sub": "integrations/${Canned}"},
                },
            },
            "Snapshot": {
                "Type": "AWS::ApiGatewayV2::Deployment",
                "DependsOn": ["Fallback"],
                "Properties": {"ApiId": {"Ref": "Socket"}, "Description": {"Ref": "Note"}},
            },
            "Live": {
                "Type": "AWS::ApiGatewayV2::Stage",
                "Properties": {
                    "ApiId": {"Ref": "Socket"},
                    "StageName": "live",
                    "DeploymentId": {"Fn::GetAtt": ["Snapshot", "DeploymentId"]},
                },
            },
        },
        "Outputs": {
            "ApiId": {"Value": {"Ref": "Socket"}},
            "OtherId": {"Value": {"Ref": "Other"}},
            "SnapshotRef": {"Value": {"Ref": "Snapshot"}},
            "SnapshotId": {"Value": {"Fn::GetAtt": ["Snapshot", "DeploymentId"]}},
        },
    })


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """Fn::GetAtt DeploymentId of an ApiGatewayV2 Deployment is the id its API minted: it pins the
    stage and survives an in-place update, and a stage on another API naming it is refused.
    """
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    agw = ctx.client("apigatewayv2")
    api_name = ctx.unique_name("sim2real-xsvc-depid-api-")
    first_note = ctx.unique_name("sim2real-xsvc-depid-one-")
    second_note = ctx.unique_name("sim2real-xsvc-depid-two-")
    body = _body(api_name, ctx.unique_name("sim2real-xsvc-depid-oth-"))

    stack_id = _launch(ctx, cfn, ctx.unique_name("sim2real-xsvc-depid-stk-"), body,
                       Parameters=[{"ParameterKey": "Note", "ParameterValue": first_note}])
    status = _settle(cfn, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"create ended {status!r}; failed resources {_failed_resources(cfn, stack_id)!r}"
    )
    out = _outputs(cfn, stack_id)
    api_id, other_id, dep_id = out["ApiId"], out["OtherId"], out["SnapshotId"]
    assert out["SnapshotRef"] == dep_id, (
        f"Ref of the Deployment {out['SnapshotRef']!r} differs from its DeploymentId {dep_id!r}"
    )

    listed = [(d["DeploymentId"], d.get("Description"))
              for d in agw.get_deployments(ApiId=api_id)["Items"]]
    assert listed == [(dep_id, first_note)], (
        f"GetDeployments listed {listed!r}; expected only the GetAtt id with the first note"
    )
    stage = agw.get_stage(ApiId=api_id, StageName="live")
    assert stage.get("DeploymentId") == dep_id, (
        f"stage 'live' points at {stage.get('DeploymentId')!r}, not the GetAtt id {dep_id!r}"
    )
    physical = cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Snapshot"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert physical == dep_id, f"physical id {physical!r} differs from GetAtt {dep_id!r}"

    cfn.update_stack(StackName=stack_id, UsePreviousTemplate=True,
                     Parameters=[{"ParameterKey": "Note", "ParameterValue": second_note}])
    status = _settle(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}; failed resources {_failed_resources(cfn, stack_id)!r}"
    )
    after = _outputs(cfn, stack_id)
    assert after["SnapshotId"] == dep_id, (
        f"a Description edit changed DeploymentId from {dep_id!r} to {after['SnapshotId']!r}"
    )
    got = agw.get_deployment(ApiId=api_id, DeploymentId=dep_id)
    assert got.get("Description") == second_note, (
        f"the deployment kept Description {got.get('Description')!r} after the update"
    )
    assert agw.get_stage(ApiId=api_id, StageName="live").get("DeploymentId") == dep_id, (
        "stage 'live' moved off the deployment after an in-place update"
    )


    # The id belongs to its own API: a stage elsewhere naming it is refused and not created.
    got = _refusal(lambda: agw.create_stage(ApiId=other_id, StageName="probe",
                                            DeploymentId=dep_id))
    assert got == ("BadRequestException", "Deployment id does not exist"), (
        f"staging the deployment on another API gave {got!r}"
    )
    stray = [s["StageName"] for s in agw.get_stages(ApiId=other_id)["Items"]]
    assert stray == [], f"the refused call left stage(s) {stray!r} on the other API"

    # The identical call on the deployment's own API succeeds.
    agw.create_stage(ApiId=api_id, StageName="probe", DeploymentId=dep_id)
    ctx.on_cleanup(lambda: agw.delete_stage(ApiId=api_id, StageName="probe"))
    staged = agw.get_stage(ApiId=api_id, StageName="probe").get("DeploymentId")
    assert staged == dep_id, f"stage 'probe' points at {staged!r}, not {dep_id!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
