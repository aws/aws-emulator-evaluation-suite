"""deploy-channel-namespace-cfn-getatt-arn-is-service-assigned."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-channel-namespace-cfn-getatt-arn-is-service-assigned"
GROUP = "deploy"
SERVICES = ["appsync", "cloudformation"]

# REVIEW_IN_PROGRESS is deliberately absent: a stack there has not run yet.
_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})

_SPACES = ("alerts", "metrics")


def _settle(cfn, stack_id: str, budget_s: float = 420.0) -> str:
    """The stack's status once it stops changing."""
    give_up = time.monotonic() + budget_s
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _SETTLED:
            return status
        if time.monotonic() > give_up:
            raise AssertionError(f"stack still {status!r} after {budget_s:.0f}s")
        time.sleep(4)


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack and raise unless it reaches DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack_id)
    status = _settle(cfn, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete settled at {status!r}")


def _template(name: str) -> str:
    iam = [{"AuthType": "AWS_IAM"}]
    resources: dict = {
        "Events": {
            "Type": "AWS::AppSync::Api",
            "Properties": {
                "Name": name,
                "EventConfig": {
                    "AuthProviders": iam,
                    "ConnectionAuthModes": iam,
                    "DefaultPublishAuthModes": iam,
                    "DefaultSubscribeAuthModes": iam,
                },
                "Tags": [{"Key": "sim2real", "Value": name}],
            },
        },
    }
    outputs: dict = {
        "ApiArn": {"Value": {"Fn::GetAtt": ["Events", "ApiArn"]}},
        "ApiId": {"Value": {"Fn::GetAtt": ["Events", "ApiId"]}},
    }
    for space in _SPACES:
        logical = space.capitalize()
        resources[logical] = {
            "Type": "AWS::AppSync::ChannelNamespace",
            "Properties": {
                "ApiId": {"Fn::GetAtt": ["Events", "ApiId"]},
                "Name": space,
                # A read-only value written into the template: the service assigns its own.
                "ChannelNamespaceArn": {"Fn::Sub": (
                    "arn:${AWS::Partition}:appsync:${AWS::Region}:${AWS::AccountId}:"
                    "apis/abcdefghijklmnopqrstuvwxyz/channelNamespace/" + space
                )},
                "Tags": [{"Key": "space", "Value": space}],
            },
        }
        outputs[f"{logical}Arn"] = {"Value": {"Fn::GetAtt": [logical, "ChannelNamespaceArn"]}}
        outputs[f"{logical}Ref"] = {"Value": {"Ref": logical}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09", "Resources": resources, "Outputs": outputs,
    })


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ChannelNamespaceArn of an AWS::AppSync::ChannelNamespace is assigned by AppSync under its
    API's ARN, whatever the template writes; GetAtt and Ref both resolve to it, and it addresses tags.
    """
    cfn = ctx.client("cloudformation")
    appsync = ctx.client("appsync")
    stack = ctx.unique_name("sim2real-xsvc-nsarn-")
    api_name = ctx.unique_name("sim2real-xsvc-nsarn-")

    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=_template(api_name),
        Tags=[{"Key": "sim2real", "Value": stack}],
    )["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cfn, stack_id))
    status = _settle(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"the stack settled at {status!r}, expected CREATE_COMPLETE"

    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]}
    api_arn = outputs["ApiArn"]
    api_id = outputs["ApiId"]

    listed = {}
    for page in appsync.get_paginator("list_channel_namespaces").paginate(apiId=api_id):
        listed.update({n["name"]: n["channelNamespaceArn"] for n in page["channelNamespaces"]})
    assert sorted(listed) == sorted(_SPACES), f"the API lists namespaces {sorted(listed)!r}"

    for space in _SPACES:
        logical = space.capitalize()
        arn = outputs[f"{logical}Arn"]
        assert arn == outputs[f"{logical}Ref"], f"GetAtt ChannelNamespaceArn and Ref of {space!r} differ"
        assert arn == f"{api_arn}/channelNamespace/{space}", (
            f"namespace {space!r} ARN is not <ApiArn>/channelNamespace/{space}"
        )
        assert "abcdefghijklmnopqrstuvwxyz" not in arn, f"namespace {space!r} took the template's ARN"
        got = appsync.get_channel_namespace(apiId=api_id, name=space)["channelNamespace"]
        assert got["channelNamespaceArn"] == arn == listed[space], (
            f"GetChannelNamespace, ListChannelNamespaces and GetAtt disagree on {space!r}'s ARN"
        )
        tags_on_arn = appsync.list_tags_for_resource(resourceArn=arn)["tags"]
        assert tags_on_arn.get("space") == space, (
            f"the 'space' tag read through {space!r}'s GetAtt ARN is {tags_on_arn.get('space')!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
