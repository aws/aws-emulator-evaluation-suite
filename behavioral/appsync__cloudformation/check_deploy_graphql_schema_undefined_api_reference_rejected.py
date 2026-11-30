"""deploy-graphql-schema-undefined-api-reference-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-graphql-schema-undefined-api-reference-rejected"
GROUP = "deploy"
SERVICES = ["appsync", "cloudformation"]

_STACK_TAGS = [
    {"Key": "sim2real", "Value": "deploy-graphql-schema-undefined-api-reference-rejected"}
]
_SETTLED = {
    "CREATE_COMPLETE",
    "CREATE_FAILED",
    "ROLLBACK_COMPLETE",
    "ROLLBACK_FAILED",
    "DELETE_COMPLETE",
    "DELETE_FAILED",
}


def _body(api_name: str, api_logical_id: str) -> str:
    """A schema whose ApiId reads the ApiId attribute of resource *api_logical_id*."""
    return json.dumps(
        {
            "AWSTemplateFormatVersion": "2010-09-09",
            "Resources": {
                "Api": {
                    "Type": "AWS::AppSync::GraphQLApi",
                    "Properties": {"Name": api_name, "AuthenticationType": "API_KEY"},
                },
                "Schema": {
                    "Type": "AWS::AppSync::GraphQLSchema",
                    "Properties": {
                        "ApiId": {"Fn::GetAtt": [api_logical_id, "ApiId"]},
                        "Definition": "type Query { status: String }",
                    },
                },
            },
            "Outputs": {"BuiltApi": {"Value": {"Fn::GetAtt": ["Api", "ApiId"]}}},
        }
    )


def _code_and_message(fn) -> tuple[str, str]:
    """The error ``fn`` raises as ``(code, message)``; a call that succeeds raises instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _await_settled(cfn, ref: str) -> dict:
    """The stack's description once its status is terminal (600 s at most)."""
    deadline = time.monotonic() + 600
    pause = 1.0
    while True:
        desc = cfn.describe_stacks(StackName=ref)["Stacks"][0]
        if desc["StackStatus"] in _SETTLED:
            return desc
        if time.monotonic() > deadline:
            raise AssertionError(f"the stack was still {desc['StackStatus']!r} after 600 s")
        time.sleep(pause)
        pause = min(pause * 1.5, 10.0)


def _remove(cfn, ref: str) -> None:
    """Delete stack *ref* and wait until DELETE_COMPLETE; a missing stack counts as removed."""
    try:
        cfn.delete_stack(StackName=ref)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    try:
        end = _await_settled(cfn, ref)["StackStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    if end != "DELETE_COMPLETE":
        raise AssertionError(f"deleting the stack ended as {end!r}")


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:deploy",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """A stack whose GraphQL schema takes its ApiId from a resource the template does not define
    is refused at submission and never exists; the same template naming the real API deploys.
    """
    cfn = ctx.client("cloudformation")
    appsync = ctx.client("appsync")
    api_name = ctx.unique_name("sim2real-xsvc-gqlref-api-")
    stack_name = ctx.unique_name("sim2real-xsvc-gqlref-")
    ctx.on_cleanup(lambda: _remove(cfn, stack_name))

    refused = _code_and_message(
        lambda: cfn.create_stack(
            StackName=stack_name, TemplateBody=_body(api_name, "MissingApi"), Tags=_STACK_TAGS
        )
    )
    expected = (
        "ValidationError",
        "Template error: instance of Fn::GetAtt references undefined resource MissingApi",
    )
    assert refused == expected, f"the dangling reference answered {refused!r}, expected {expected!r}"

    never = _code_and_message(lambda: cfn.describe_stacks(StackName=stack_name))
    assert never == ("ValidationError", f"Stack with id {stack_name} does not exist"), (
        f"after the refusal DescribeStacks answered {never!r}"
    )

    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_body(api_name, "Api"), Tags=_STACK_TAGS
    )["StackId"]
    ctx.on_cleanup(lambda: _remove(cfn, stack_id))
    desc = _await_settled(cfn, stack_id)
    assert desc["StackStatus"] == "CREATE_COMPLETE", (
        f"the control stack ended as {desc['StackStatus']!r}"
    )
    built = {o["OutputKey"]: o["OutputValue"] for o in desc.get("Outputs", [])}["BuiltApi"]
    api = appsync.get_graphql_api(apiId=built)["graphqlApi"]
    assert api["name"] == api_name, f"the control stack built API {api['name']!r}, not {api_name!r}"
    state = appsync.get_schema_creation_status(apiId=built)["status"]
    assert state == "SUCCESS", f"the control API's schema status is {state!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
