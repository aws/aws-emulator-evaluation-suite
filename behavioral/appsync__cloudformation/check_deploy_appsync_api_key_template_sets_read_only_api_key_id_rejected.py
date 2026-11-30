"""deploy-appsync-api-key-template-sets-read-only-api-key-id-rejected."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-appsync-api-key-template-sets-read-only-api-key-id-rejected"
GROUP = "deploy"
SERVICES = ["appsync", "cloudformation"]

_TAGS = [{"Key": "sim2real", "Value": CHECK}]
#: A stack transition here takes about a minute; the cap only stops a hung poll.
_STACK_CAP_S = 600.0
_POLL_S = 2.0
_SDL = "type Query {\n  hello: String\n}\n"
#: A well-formed key id the service never minted.
_FORGED_ID = "da2-readonlyattributeprobe00"


def _template(name: str, description: str, forged_id: str | None) -> str:
    key_props = {"ApiId": {"Fn::GetAtt": ["Gql", "ApiId"]}, "Description": description}
    if forged_id is not None:
        key_props["ApiKeyId"] = forged_id
    body = {
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Gql": {
                "Type": "AWS::AppSync::GraphQLApi",
                "Properties": {"Name": name, "AuthenticationType": "API_KEY", "Tags": _TAGS},
            },
            "Sdl": {
                "Type": "AWS::AppSync::GraphQLSchema",
                "Properties": {"ApiId": {"Fn::GetAtt": ["Gql", "ApiId"]}, "Definition": _SDL},
            },
            "AccessKey": {
                "Type": "AWS::AppSync::ApiKey",
                "DependsOn": "Sdl",
                "Properties": key_props,
            },
        },
        "Outputs": {
            "ApiId": {"Value": {"Fn::GetAtt": ["Gql", "ApiId"]}},
            "KeyArn": {"Value": {"Fn::GetAtt": ["AccessKey", "Arn"]}},
            "KeyId": {"Value": {"Fn::GetAtt": ["AccessKey", "ApiKeyId"]}},
        },
    }
    return json.dumps(body)


def _wait_stack(ctx, cfn, stack_id: str) -> dict:
    """Poll the stack until it leaves every *_IN_PROGRESS status."""
    deadline = time.monotonic() + min(_STACK_CAP_S, max(ctx.time_left() - 60, 30))
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} at the poll cap")
        time.sleep(_POLL_S)


def _failed_events(cfn, stack_id: str) -> list[tuple[str, str]]:
    events = []
    for page in cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id):
        for e in page["StackEvents"]:
            if e["ResourceStatus"].endswith("_FAILED"):
                events.append((e["LogicalResourceId"], e["ResourceStatus"]))
    return events


def _outputs(stack: dict) -> dict:
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def _key_descriptions(appsync, api_id: str) -> dict:
    """ApiKey id -> description, as AppSync lists them."""
    found = {}
    for page in appsync.get_paginator("list_api_keys").paginate(apiId=api_id):
        for k in page["apiKeys"]:
            found[k["id"]] = k.get("description")
    return found


def _delete_stack(ctx, cfn, stack_id: str) -> None:
    try:
        cfn.delete_stack(StackName=stack_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    stack = _wait_stack(ctx, cfn, stack_id)
    if stack["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {stack['StackStatus']!r}")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:deploy",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """ApiKeyId of AWS::AppSync::ApiKey is read-only: a template that sets it fails its update.

    The rollback keeps the minted key and its description; the same update without it applies.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-appsync-apikey.html
    """
    cfn = ctx.client("cloudformation")
    appsync = ctx.client("appsync")
    name = ctx.unique_name("sim2real-xsvc-rokey-")
    stack_name = ctx.unique_name("sim2real-xsvc-rokey-stack-")

    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_template(name, "first", None), Tags=_TAGS
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete_stack(ctx, cfn, sid))
    stack = _wait_stack(ctx, cfn, stack_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"create ended {stack['StackStatus']!r}; failed events {_failed_events(cfn, stack_id)!r}"
    )
    out = _outputs(stack)
    api_id, key_id = out["ApiId"], out["KeyId"]
    assert key_id != _FORGED_ID, "the minted key id equals the forged one"
    assert out["KeyArn"] == f"arn:aws:appsync:{ctx.region}:{ctx.account}:apis/{api_id}/apikeys/{key_id}", (
        "GetAtt Arn does not name the GetAtt ApiKeyId under the stack's API"
    )
    listed = _key_descriptions(appsync, api_id)
    assert listed == {key_id: "first"}, (
        f"ListApiKeys after create held {len(listed)} key(s) with descriptions "
        f"{sorted(map(str, listed.values()))!r}; want the GetAtt key with 'first'"
    )

    # The refused update: a new description plus the read-only ApiKeyId.
    try:
        cfn.update_stack(StackName=stack_id, TemplateBody=_template(name, "second", _FORGED_ID))
    except ClientError as exc:
        raise AssertionError(
            f"UpdateStack refused at once: {exc.response['Error']['Code']!r} "
            f"{exc.response['Error']['Message']!r}"
        ) from exc
    stack = _wait_stack(ctx, cfn, stack_id)
    failed = _failed_events(cfn, stack_id)
    assert stack["StackStatus"] == "UPDATE_ROLLBACK_COMPLETE", (
        f"update setting ApiKeyId ended {stack['StackStatus']!r}; failed events {failed!r}; "
        f"outputs key id changed: {_outputs(stack).get('KeyId') != key_id!r}"
    )
    assert ("AccessKey", "UPDATE_FAILED") in failed, (
        f"failed events {failed!r} do not name AccessKey UPDATE_FAILED"
    )
    assert _outputs(stack)["KeyId"] == key_id, "the rollback changed the GetAtt ApiKeyId"
    listed = _key_descriptions(appsync, api_id)
    assert listed == {key_id: "first"}, (
        f"after the rollback ListApiKeys held {len(listed)} key(s) with descriptions "
        f"{sorted(map(str, listed.values()))!r}; want the original key with 'first'"
    )

    # The legal neighbour: the identical update without ApiKeyId applies in place.
    cfn.update_stack(StackName=stack_id, TemplateBody=_template(name, "second", None))
    stack = _wait_stack(ctx, cfn, stack_id)
    assert stack["StackStatus"] == "UPDATE_COMPLETE", (
        f"the update without ApiKeyId ended {stack['StackStatus']!r}; "
        f"failed events {_failed_events(cfn, stack_id)!r}"
    )
    assert _outputs(stack)["KeyId"] == key_id, "a Description change replaced the key"
    listed = _key_descriptions(appsync, api_id)
    assert listed == {key_id: "second"}, (
        f"after the in-place update ListApiKeys held {len(listed)} key(s) with descriptions "
        f"{sorted(map(str, listed.values()))!r}; want the original key with 'second'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
