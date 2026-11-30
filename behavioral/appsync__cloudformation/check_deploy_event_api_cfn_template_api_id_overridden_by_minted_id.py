"""deploy-event-api-cfn-template-api-id-overridden-by-minted-id."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-event-api-cfn-template-api-id-overridden-by-minted-id"
GROUP = "deploy"
SERVICES = ["appsync", "cloudformation"]

# REVIEW_IN_PROGRESS is deliberately absent: a stack there has not run yet.
_SETTLED = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
})

# Shaped like an AppSync-minted id; it names no API that exists.
_CLAIMED_ID = "abcdefghijklmnopqrstuvwxyz"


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
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Events": {
                "Type": "AWS::AppSync::Api",
                "Properties": {
                    "Name": name,
                    "ApiId": _CLAIMED_ID,
                    "EventConfig": {
                        "AuthProviders": [{"AuthType": "AWS_IAM"}],
                        "ConnectionAuthModes": [{"AuthType": "AWS_IAM"}],
                        "DefaultPublishAuthModes": [{"AuthType": "AWS_IAM"}],
                        "DefaultSubscribeAuthModes": [{"AuthType": "AWS_IAM"}],
                    },
                    "Tags": [{"Key": "sim2real", "Value": name}],
                },
            },
        },
        "Outputs": {
            "Ref": {"Value": {"Ref": "Events"}},
            "Id": {"Value": {"Fn::GetAtt": ["Events", "ApiId"]}},
            "Arn": {"Value": {"Fn::GetAtt": ["Events", "ApiArn"]}},
        },
    })


def _owned_api_ids(appsync, name: str) -> list[str]:
    """Ids of every Event API named ``name``."""
    ids = []
    for page in appsync.get_paginator("list_apis").paginate():
        ids.extend(a["apiId"] for a in page["apis"] if a["name"] == name)
    return ids


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:negative-classes",
      "concern:representation", "plane:control")
def run(ctx) -> None:
    """ApiId of an AWS::AppSync::Api is read-only: an ApiId written in the template is not used,
    and GetAtt ApiId and Ref resolve to the id AppSync minted for the one API the stack made.
    """
    cfn = ctx.client("cloudformation")
    appsync = ctx.client("appsync")
    stack = ctx.unique_name("sim2real-xsvc-apiid-")
    api_name = ctx.unique_name("sim2real-xsvc-apiid-")

    stack_id = cfn.create_stack(
        StackName=stack, TemplateBody=_template(api_name),
        Tags=[{"Key": "sim2real", "Value": stack}],
    )["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cfn, stack_id))
    status = _settle(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"the stack settled at {status!r}, expected CREATE_COMPLETE"

    outputs = {o["OutputKey"]: o["OutputValue"]
               for o in cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]}
    assert outputs["Id"] != _CLAIMED_ID, "GetAtt ApiId returned the id the template wrote"

    owned = _owned_api_ids(appsync, api_name)
    assert owned == [outputs["Id"]], (
        f"ListApis holds {len(owned)} API(s) named for the stack, matching GetAtt ApiId: "
        f"{[i == outputs['Id'] for i in owned]!r}"
    )
    api = appsync.get_api(apiId=outputs["Id"])["api"]
    assert api["apiId"] == outputs["Id"], "GetApi answered a different apiId than it was asked for"
    assert outputs["Arn"] == api["apiArn"] == outputs["Ref"], (
        "GetAtt ApiArn, Ref and GetApi apiArn differ"
    )
    assert api["apiArn"].endswith(f":apis/{outputs['Id']}"), (
        "the API's ARN does not end with apis/<GetAtt ApiId>"
    )

    try:
        claimed = appsync.get_api(apiId=_CLAIMED_ID)
    except ClientError as exc:
        err = exc.response["Error"]
        assert (err["Code"], err["Message"]) == ("NotFoundException", "API not found."), (
            f"GetApi of the template's ApiId answered {err['Code']!r}: {err['Message']!r}"
        )
    else:
        raise AssertionError(f"the template's ApiId names an API: {claimed['api']['name']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
