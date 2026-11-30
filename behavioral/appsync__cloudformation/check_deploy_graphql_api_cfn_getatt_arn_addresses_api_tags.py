"""deploy-graphql-api-cfn-getatt-arn-addresses-api-tags."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-graphql-api-cfn-getatt-arn-addresses-api-tags"
GROUP = "deploy"
SERVICES = ["appsync", "cloudformation"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
#: Bounds a hung stack transition; an AppSync stack settles in well under a minute.
_SETTLE_LIMIT_S = 600.0
#: Tags written through the stack may take a moment to show on the API.
_TAG_LIMIT_S = 60.0
_PAUSE_S = 3.0


def _template(api_name: str, tier: str) -> str:
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "Graph": {
                    "Type": "AWS::AppSync::GraphQLApi",
                    "Properties": {
                        "Name": api_name,
                        "AuthenticationType": "AWS_IAM",
                        "Tags": [*_LABEL, {"Key": "tier", "Value": tier}],
                    },
                }
            },
            "Outputs": {
                "Arn": {"Value": {"Fn::GetAtt": ["Graph", "Arn"]}},
                "Ref": {"Value": {"Ref": "Graph"}},
                "ApiId": {"Value": {"Fn::GetAtt": ["Graph", "ApiId"]}},
            },
        }
    )


def _refusal(call) -> tuple[str, str]:
    """The (code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call returned {answer!r}")


def _settled(cfn, stack_id: str) -> dict:
    """The stack once no ``*_IN_PROGRESS`` status remains (REVIEW_IN_PROGRESS included)."""
    deadline = time.monotonic() + _SETTLE_LIMIT_S
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if not stack["StackStatus"].endswith("_IN_PROGRESS"):
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after {_SETTLE_LIMIT_S}s")
        time.sleep(_PAUSE_S)


def _drop_stack(cfn, stack_id: str) -> None:
    """Delete by stack id (a no-op once deleted) and require DELETE_COMPLETE."""
    cfn.delete_stack(StackName=stack_id)
    stack = _settled(cfn, stack_id)
    if stack["StackStatus"] != "DELETE_COMPLETE":
        raise AssertionError(
            f"stack delete ended {stack['StackStatus']!r}: {stack.get('StackStatusReason')!r}"
        )


def _outputs(stack: dict) -> dict:
    out = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    assert set(out) == {"Arn", "Ref", "ApiId"}, f"outputs {sorted(out)!r}"
    return out


def _tier_is(appsync, arn: str, tier: str) -> None:
    """Poll ListTagsForResource on ``arn`` until the tier tag reads ``tier``."""
    deadline = time.monotonic() + _TAG_LIMIT_S
    while True:
        held = appsync.list_tags_for_resource(resourceArn=arn)["tags"]
        if held.get("tier") == tier and held.get("sim2real") == CHECK:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"tags on the API's ARN are {held!r}, want tier={tier!r}")
        time.sleep(_PAUSE_S)


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """GetAtt Arn on AWS::AppSync::GraphQLApi is the ARN AppSync mints for the API (also its Ref):
    it addresses the API's tags, stays fixed across an in-place update and is unknown after delete.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-appsync-graphqlapi.html
    """
    cfn = ctx.client("cloudformation")
    appsync = ctx.client("appsync")
    api_name = ctx.unique_name("sim2real-xsvc-apiarn-")
    stack_name = ctx.unique_name("sim2real-xsvc-apiarn-stack-")

    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_template(api_name, "bronze"), Tags=_LABEL
    )["StackId"]
    ctx.on_cleanup(lambda: _drop_stack(cfn, stack_id))
    stack = _settled(cfn, stack_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"stack ended {stack['StackStatus']!r}: {stack.get('StackStatusReason')!r}"
    )
    out = _outputs(stack)
    arn, api_id = out["Arn"], out["ApiId"]
    partition = stack_id.split(":")[1]
    assert arn == f"arn:{partition}:appsync:{ctx.region}:{ctx.account}:apis/{api_id}", (
        "GetAtt Arn is not arn:<partition>:appsync:<region>:<account>:apis/<GetAtt ApiId>"
    )
    assert out["Ref"] == arn, "Ref of the API is not its GetAtt Arn"
    physical = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Graph")[
        "StackResourceDetail"
    ]["PhysicalResourceId"]
    assert physical == arn, "the API's physical id is not its GetAtt Arn"
    held = appsync.get_graphql_api(apiId=api_id)["graphqlApi"]
    assert (held["arn"], held["name"]) == (arn, api_name), (
        "GetGraphqlApi reports a different ARN or name than the stack declared"
    )
    _tier_is(appsync, arn, "bronze")

    # A tag change is in place: the same ARN now carries the new value.
    cfn.update_stack(StackName=stack_id, TemplateBody=_template(api_name, "silver"), Tags=_LABEL)
    stack = _settled(cfn, stack_id)
    assert stack["StackStatus"] == "UPDATE_COMPLETE", (
        f"update ended {stack['StackStatus']!r}: {stack.get('StackStatusReason')!r}"
    )
    assert _outputs(stack)["Arn"] == arn, "an in-place tag update changed the API's GetAtt Arn"
    _tier_is(appsync, arn, "silver")

    _drop_stack(cfn, stack_id)
    gone = _refusal(lambda: appsync.list_tags_for_resource(resourceArn=arn))
    assert gone == ("NotFoundException", "Resource was not found"), (
        f"ListTagsForResource on the deleted API's ARN answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
