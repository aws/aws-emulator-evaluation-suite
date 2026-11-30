"""deploy-function-configuration-cfn-api-id-change-replaces-function."""

from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-function-configuration-cfn-api-id-change-replaces-function"
GROUP = "deploy"
SERVICES = ["appsync", "cloudformation"]

_LABEL = [{"Key": "sim2real", "Value": CHECK}]
#: Bounds a hung stack transition; an AppSync stack settles in well under a minute.
_SETTLE_LIMIT_S = 600.0
_PAUSE_S = 3.0

_JS = (
    "export function request(ctx) {\n  return {};\n}\n\n"
    "export function response(ctx) {\n  return ctx.prev.result;\n}\n"
)


def _template(prefix: str) -> str:
    """Two APIs, each with a NONE source; the function's ApiId follows the Home parameter."""
    on_east = {"Fn::GetAtt": ["East", "ApiId"]}
    on_west = {"Fn::GetAtt": ["West", "ApiId"]}
    resources: dict = {}
    for logical, ref in (("East", on_east), ("West", on_west)):
        resources[logical] = {
            "Type": "AWS::AppSync::GraphQLApi",
            "Properties": {
                "Name": f"{prefix}-{logical.lower()}",
                "AuthenticationType": "AWS_IAM",
                "Tags": _LABEL,
            },
        }
        resources[f"{logical}Blank"] = {
            "Type": "AWS::AppSync::DataSource",
            "Properties": {"ApiId": ref, "Name": "blank", "Type": "NONE"},
        }
    resources["Mover"] = {
        "Type": "AWS::AppSync::FunctionConfiguration",
        "DependsOn": ["EastBlank", "WestBlank"],
        "Properties": {
            "ApiId": {"Fn::If": ["AtWest", on_west, on_east]},
            "Name": "mover",
            "DataSourceName": "blank",
            "Runtime": {"Name": "APPSYNC_JS", "RuntimeVersion": "1.0.0"},
            "Code": _JS,
        },
    }
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Parameters": {
                "Home": {"Type": "String", "AllowedValues": ["east", "west"], "Default": "east"}
            },
            "Conditions": {"AtWest": {"Fn::Equals": [{"Ref": "Home"}, "west"]}},
            "Resources": resources,
            "Outputs": {
                "EastId": {"Value": on_east},
                "WestId": {"Value": on_west},
                "MoverArn": {"Value": {"Fn::GetAtt": ["Mover", "FunctionArn"]}},
                "MoverId": {"Value": {"Fn::GetAtt": ["Mover", "FunctionId"]}},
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
    assert set(out) == {"EastId", "WestId", "MoverArn", "MoverId"}, f"outputs {sorted(out)!r}"
    return out


def _function_names(appsync, api_id: str) -> list[str]:
    pages = appsync.get_paginator("list_functions").paginate(apiId=api_id)
    return sorted(f["name"] for page in pages for f in page["functions"])


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """ApiId is create-only on AWS::AppSync::FunctionConfiguration: pointing it at another API
    replaces the function, so a new one exists under the new API and the old API holds none.

    Reference:
    https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-appsync-functionconfiguration.html
    """
    cfn = ctx.client("cloudformation")
    appsync = ctx.client("appsync")
    prefix = ctx.unique_name("sim2real-xsvc-fnmove-")
    stack_name = ctx.unique_name("sim2real-xsvc-fnmove-stack-")

    stack_id = cfn.create_stack(
        StackName=stack_name,
        TemplateBody=_template(prefix),
        Parameters=[{"ParameterKey": "Home", "ParameterValue": "east"}],
        Tags=_LABEL,
    )["StackId"]
    ctx.on_cleanup(lambda: _drop_stack(cfn, stack_id))
    stack = _settled(cfn, stack_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"stack ended {stack['StackStatus']!r}: {stack.get('StackStatusReason')!r}"
    )
    before = _outputs(stack)
    east, west = before["EastId"], before["WestId"]
    assert east != west, "the two APIs share an ApiId"
    east_arn = appsync.get_graphql_api(apiId=east)["graphqlApi"]["arn"]
    west_arn = appsync.get_graphql_api(apiId=west)["graphqlApi"]["arn"]
    assert before["MoverArn"] == f"{east_arn}/functions/{before['MoverId']}", (
        "the function's ARN is not under the east API it was created in"
    )
    assert _function_names(appsync, east) == ["mover"], "east API does not hold the function"
    assert _function_names(appsync, west) == [], "west API holds a function before the move"

    cfn.update_stack(
        StackName=stack_id,
        UsePreviousTemplate=True,
        Parameters=[{"ParameterKey": "Home", "ParameterValue": "west"}],
        Tags=_LABEL,
    )
    stack = _settled(cfn, stack_id)
    assert stack["StackStatus"] == "UPDATE_COMPLETE", (
        f"update ended {stack['StackStatus']!r}: {stack.get('StackStatusReason')!r}"
    )
    after = _outputs(stack)
    assert (after["EastId"], after["WestId"]) == (east, west), "an API changed id on the move"
    assert after["MoverArn"] != before["MoverArn"], "the function kept its ARN across an ApiId change"
    assert after["MoverArn"] == f"{west_arn}/functions/{after['MoverId']}", (
        "the replacement function's ARN is not under the west API"
    )
    physical = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Mover")[
        "StackResourceDetail"
    ]["PhysicalResourceId"]
    assert physical == after["MoverArn"], "the stack does not track the replacement function"
    held = appsync.get_function(apiId=west, functionId=after["MoverId"])["functionConfiguration"]
    assert (held["name"], held["functionArn"]) == ("mover", after["MoverArn"]), (
        f"GetFunction on the west API holds name {held['name']!r} and a different ARN"
    )

    # The replaced function was deleted from the east API, which itself remains.
    assert _function_names(appsync, east) == [], "east API still lists a function after the move"
    old = _refusal(lambda: appsync.get_function(apiId=east, functionId=before["MoverId"]))
    want = ("NotFoundException", f"function id {before['MoverId']} not found")
    assert old == want, f"GetFunction for the replaced function answered {old!r}, want {want!r}"
    assert appsync.get_graphql_api(apiId=east)["graphqlApi"]["arn"] == east_arn, "east API changed"

    _drop_stack(cfn, stack_id)
    for api_id in (east, west):
        gone = _refusal(lambda a=api_id: appsync.get_graphql_api(apiId=a))
        assert gone == ("NotFoundException", "API not found."), (
            f"GetGraphqlApi after the stack delete answered {gone!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
