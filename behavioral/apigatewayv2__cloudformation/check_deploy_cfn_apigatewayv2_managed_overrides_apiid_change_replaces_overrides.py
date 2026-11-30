"""deploy-cfn-apigatewayv2-managed-overrides-apiid-change-replaces-overrides."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-cfn-apigatewayv2-managed-overrides-apiid-change-replaces-overrides"
GROUP = "deploy"
SERVICES = ["apigatewayv2", "cloudformation"]

#: Caps a stuck stack operation; it is not a speed expectation.
_STACK_LIMIT_S = 900.0
_STEP_S = 4.0
_CFN_TAGS = [{"Key": "sim2real", "Value": CHECK}]
_HANDLER = "def handler(event, context):\n    return {'statusCode': 204}\n"


def _stack_body(stem: str, owner: str, wording: str) -> str:
    """A function, two quick-create HTTP APIs targeting it, and overrides on ``owner``."""

    def quick_api(tail: str) -> dict:
        return {
            "Type": "AWS::ApiGatewayV2::Api",
            "Properties": {
                "Name": f"{stem}-{tail}",
                "ProtocolType": "HTTP",
                "Target": {"Fn::GetAtt": ["Handler", "Arn"]},
                "DisableExecuteApiEndpoint": True,
                "Tags": {"sim2real": CHECK},
            },
        }

    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "HandlerRole": {
                    "Type": "AWS::IAM::Role",
                    "Properties": {
                        "AssumeRolePolicyDocument": {
                            "Version": "2012-10-17",
                            "Statement": [{
                                "Effect": "Allow",
                                "Principal": {"Service": "lambda.amazonaws.com"},
                                "Action": "sts:AssumeRole",
                            }],
                        },
                        "Tags": _CFN_TAGS,
                    },
                },
                "Handler": {
                    "Type": "AWS::Lambda::Function",
                    "Properties": {
                        "Runtime": "python3.13",
                        "Handler": "index.handler",
                        "Role": {"Fn::GetAtt": ["HandlerRole", "Arn"]},
                        "Code": {"ZipFile": _HANDLER},
                        "Tags": _CFN_TAGS,
                    },
                },
                "NorthApi": quick_api("north"),
                "SouthApi": quick_api("south"),
                "Overrides": {
                    "Type": "AWS::ApiGatewayV2::ApiGatewayManagedOverrides",
                    "Properties": {
                        "ApiId": {"Ref": owner},
                        "Stage": {"Description": wording},
                        "Integration": {"Description": wording},
                    },
                },
            },
        }
    )


def _quiesce(cfn, stack_id: str) -> str:
    """Wait for the stack to reach a status that is not in progress."""
    stop = time.monotonic() + _STACK_LIMIT_S
    while True:
        now = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not now.endswith("_IN_PROGRESS"):
            return now
        if time.monotonic() > stop:
            raise AssertionError(f"stack remained {now!r} past {_STACK_LIMIT_S}s")
        time.sleep(_STEP_S)


def _logical_map(cfn, stack_id: str) -> dict:
    listed = cfn.describe_stack_resources(StackName=stack_id)["StackResources"]
    return {r["LogicalResourceId"]: r["PhysicalResourceId"] for r in listed}


def _managed_view(agw, api_id: str) -> tuple:
    """(stage description, managed integration descriptions) of a quick-create API."""
    stage = agw.get_stage(ApiId=api_id, StageName="$default")
    notes, token = [], None
    while True:
        page = agw.get_integrations(ApiId=api_id, **({"NextToken": token} if token else {}))
        notes += [i.get("Description") for i in page.get("Items", []) if i.get("ApiGatewayManaged")]
        token = page.get("NextToken")
        if not token:
            return stage.get("Description"), notes


def _destroy(cfn, stack_id: str) -> None:
    cfn.delete_stack(StackName=stack_id)
    cfn.get_waiter("stack_delete_complete").wait(
        StackName=stack_id, WaiterConfig={"Delay": 2, "MaxAttempts": 200}
    )


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Managed overrides update their API in place, and a new create-only ApiId makes a new
    overrides resource that rewrites the other API's quick-create stage and integration.
    """
    cfn = ctx.client("cloudformation")
    agw = ctx.client("apigatewayv2")
    stem = ctx.unique_name("sim2real-xsvc-qc-")
    stack = ctx.unique_name("sim2real-xsvc-ovr-")

    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=_stack_body(stem, "NorthApi", "first pass"),
        Capabilities=["CAPABILITY_IAM"], Tags=_CFN_TAGS,
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _destroy(cfn, sid))
    now = _quiesce(cfn, stack_id)
    assert now == "CREATE_COMPLETE", f"create finished {now!r}, wanted CREATE_COMPLETE"

    ids = _logical_map(cfn, stack_id)
    north, south, original = ids["NorthApi"], ids["SouthApi"], ids["Overrides"]
    assert _managed_view(agw, north) == ("first pass", ["first pass"]), (
        f"the overridden API reads {_managed_view(agw, north)!r}"
    )
    untouched = _managed_view(agw, south)
    assert untouched == (None, [None]), (
        f"the API without overrides already reads {untouched!r}"
    )

    # Control: changing an override value is an in-place update of the same resource.
    cfn.update_stack(StackName=stack_id, TemplateBody=_stack_body(stem, "NorthApi", "second pass"),
                     Capabilities=["CAPABILITY_IAM"])
    now = _quiesce(cfn, stack_id)
    assert now == "UPDATE_COMPLETE", f"the value update finished {now!r}"
    assert _logical_map(cfn, stack_id)["Overrides"] == original, "a value change keeps the id"
    assert _managed_view(agw, north) == ("second pass", ["second pass"]), (
        f"after the value update the API reads {_managed_view(agw, north)!r}"
    )

    cfn.update_stack(StackName=stack_id, TemplateBody=_stack_body(stem, "SouthApi", "second pass"),
                     Capabilities=["CAPABILITY_IAM"])
    now = _quiesce(cfn, stack_id)
    assert now == "UPDATE_COMPLETE", f"the ApiId update finished {now!r}"
    after = _logical_map(cfn, stack_id)
    assert after["Overrides"] != original, "an ApiId change must replace the overrides resource"
    assert (after["NorthApi"], after["SouthApi"]) == (north, south), "both APIs must be kept"
    assert _managed_view(agw, south) == ("second pass", ["second pass"]), (
        f"the newly overridden API reads {_managed_view(agw, south)!r}"
    )

    _destroy(cfn, stack_id)
    final = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    assert final == "DELETE_COMPLETE", f"the stack delete finished {final!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
