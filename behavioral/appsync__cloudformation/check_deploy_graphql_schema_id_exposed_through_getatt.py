"""deploy-graphql-schema-id-exposed-through-getatt."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-graphql-schema-id-exposed-through-getatt"
GROUP = "deploy"
SERVICES = ["appsync", "cloudformation"]

_STACK_TAGS = [{"Key": "sim2real", "Value": "deploy-graphql-schema-id-exposed-through-getatt"}]
_TERMINAL = {
    "CREATE_COMPLETE",
    "CREATE_FAILED",
    "ROLLBACK_COMPLETE",
    "ROLLBACK_FAILED",
    "DELETE_COMPLETE",
    "DELETE_FAILED",
}


def _template(api_name: str, field: str) -> str:
    """An API and its schema, publishing the schema's Id through both GetAtt and Ref."""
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
                        "ApiId": {"Fn::GetAtt": ["Api", "ApiId"]},
                        "Definition": f"type Query {{ {field}: String }}",
                    },
                },
            },
            "Outputs": {
                "ApiId": {"Value": {"Fn::GetAtt": ["Api", "ApiId"]}},
                "SchemaAttr": {"Value": {"Fn::GetAtt": ["Schema", "Id"]}},
                "SchemaRef": {"Value": {"Ref": "Schema"}},
            },
        }
    )


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _settle(cfn, stack_id: str) -> dict:
    """Poll the stack until a terminal status and return its description."""
    deadline = time.monotonic() + 600
    delay = 1.0
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        if stack["StackStatus"] in _TERMINAL:
            return stack
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {stack['StackStatus']!r} after 600 s")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _delete_stack(cfn, stack_id: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; a stack already gone is fine."""
    try:
        cfn.delete_stack(StackName=stack_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return
        raise
    status = _settle(cfn, stack_id)["StackStatus"]
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended as {status!r}")


@tags(
    "axis:happy-path",
    "cap:c3",
    "concern:deploy",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A stack-built GraphQL schema publishes a service-set Id through Fn::GetAtt, equal to its
    Ref and physical id, for a schema AppSync then serves; deleting the stack removes the API.
    """
    cfn = ctx.client("cloudformation")
    appsync = ctx.client("appsync")
    field = "greeting"
    stack_name = ctx.unique_name("sim2real-xsvc-gqlid-")
    stack_id = cfn.create_stack(
        StackName=stack_name,
        TemplateBody=_template(ctx.unique_name("sim2real-xsvc-gqlid-api-"), field),
        Tags=_STACK_TAGS,
    )["StackId"]
    ctx.on_cleanup(lambda: _delete_stack(cfn, stack_id))

    stack = _settle(cfn, stack_id)
    assert stack["StackStatus"] == "CREATE_COMPLETE", (
        f"stack create ended as {stack['StackStatus']!r}"
    )
    outputs = {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}
    api_id = outputs["ApiId"]
    schema_id = outputs["SchemaAttr"]
    physical = cfn.describe_stack_resource(StackName=stack_id, LogicalResourceId="Schema")[
        "StackResourceDetail"
    ]["PhysicalResourceId"]
    assert schema_id == outputs["SchemaRef"] == physical, (
        f"GetAtt Id {schema_id!r}, Ref {outputs['SchemaRef']!r} and physical id {physical!r} differ"
    )
    # The service derives the schema's Id from the API it belongs to.
    assert schema_id == f"{api_id}GraphQLSchema", (
        f"the schema Id is {schema_id!r}; expected the API id followed by 'GraphQLSchema'"
    )

    status = appsync.get_schema_creation_status(apiId=api_id)["status"]
    assert status == "SUCCESS", f"the API's schema build status is {status!r}"
    sdl = appsync.get_introspection_schema(apiId=api_id, format="SDL")["schema"].read().decode()
    assert f"{field}: String" in sdl, f"the served schema lacks the template's field: {sdl!r}"

    cfn.delete_stack(StackName=stack_id)
    final = _settle(cfn, stack_id)["StackStatus"]
    assert final == "DELETE_COMPLETE", f"stack delete ended as {final!r}"
    gone = _refusal(lambda: appsync.get_graphql_api(apiId=api_id))
    assert gone == ("NotFoundException", "API not found."), (
        f"after the stack delete, GetGraphqlApi answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
