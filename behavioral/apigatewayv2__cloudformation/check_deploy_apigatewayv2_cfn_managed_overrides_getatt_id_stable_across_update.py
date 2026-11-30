"""deploy-apigatewayv2-cfn-managed-overrides-getatt-id-stable-across-update."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-apigatewayv2-cfn-managed-overrides-getatt-id-stable-across-update"
GROUP = "deploy"
SERVICES = ["apigatewayv2", "cloudformation"]

_HANDLER = "def handler(event, context):\n    return {'statusCode': 204}\n"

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


def _body(api_name):
    """A quick-create HTTP API targeting a function the template owns, with its default endpoint
    off, and managed overrides writing the $default stage's Description from a parameter."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Parameters": {"StageNote": {"Type": "String"}},
        "Resources": {
            "Runner": {
                "Type": "AWS::IAM::Role",
                "Properties": {
                    "AssumeRolePolicyDocument": {
                        "Version": "2012-10-17",
                        "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                                       "Principal": {"Service": "lambda.amazonaws.com"}}],
                    },
                },
            },
            "Handler": {
                "Type": "AWS::Lambda::Function",
                "Properties": {
                    "Runtime": "python3.13",
                    "Handler": "index.handler",
                    "Role": {"Fn::GetAtt": ["Runner", "Arn"]},
                    "Code": {"ZipFile": _HANDLER},
                },
            },
            "Quick": {
                "Type": "AWS::ApiGatewayV2::Api",
                "Properties": {
                    "Name": api_name,
                    "ProtocolType": "HTTP",
                    "Target": {"Fn::GetAtt": ["Handler", "Arn"]},
                    "DisableExecuteApiEndpoint": True,
                },
            },
            "Tweaks": {
                "Type": "AWS::ApiGatewayV2::ApiGatewayManagedOverrides",
                "Properties": {"ApiId": {"Ref": "Quick"},
                               "Stage": {"Description": {"Ref": "StageNote"}}},
            },
        },
        "Outputs": {
            "ApiId": {"Value": {"Ref": "Quick"}},
            "TweaksRef": {"Value": {"Ref": "Tweaks"}},
            "TweaksId": {"Value": {"Fn::GetAtt": ["Tweaks", "Id"]}},
        },
    })


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Fn::GetAtt Id of ApiGatewayV2 managed overrides is the overridden API's id, equal to the Ref,
    and an in-place update rewriting the $default stage Description leaves it unchanged.
    """
    ctx.verify_account_safety()
    cfn = ctx.client("cloudformation")
    agw = ctx.client("apigatewayv2")
    first = ctx.unique_name("sim2real-xsvc-ovid-one-")
    second = ctx.unique_name("sim2real-xsvc-ovid-two-")
    body = _body(ctx.unique_name("sim2real-xsvc-ovid-api-"))

    stack_id = _launch(ctx, cfn, ctx.unique_name("sim2real-xsvc-ovid-stk-"), body,
                       Parameters=[{"ParameterKey": "StageNote", "ParameterValue": first}],
                       Capabilities=["CAPABILITY_IAM"])
    status = _settle(cfn, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"create ended {status!r}; failed resources {_failed_resources(cfn, stack_id)!r}"
    )
    out = _outputs(cfn, stack_id)
    api_id, overrides_id = out["ApiId"], out["TweaksId"]
    assert (out["TweaksRef"], overrides_id) == (api_id, api_id), (
        f"Ref {out['TweaksRef']!r} and GetAtt Id {overrides_id!r} vs ApiId {api_id!r}"
    )
    note = agw.get_stage(ApiId=api_id, StageName="$default").get("Description")
    assert note == first, f"$default stage Description is {note!r}, expected the first note"

    cfn.update_stack(StackName=stack_id, UsePreviousTemplate=True,
                     Parameters=[{"ParameterKey": "StageNote", "ParameterValue": second}],
                     Capabilities=["CAPABILITY_IAM"])
    status = _settle(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}; failed resources {_failed_resources(cfn, stack_id)!r}"
    )
    after = _outputs(cfn, stack_id)["TweaksId"]
    assert after == api_id, f"the update moved GetAtt Id from the ApiId to {after!r}"
    note = agw.get_stage(ApiId=api_id, StageName="$default").get("Description")
    assert note == second, f"$default stage Description is {note!r} after the update"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
