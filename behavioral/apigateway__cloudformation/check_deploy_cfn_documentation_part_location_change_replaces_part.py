"""deploy-cfn-documentation-part-location-change-replaces-part."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-documentation-part-location-change-replaces-part"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]

_DOC_BODY = json.dumps({"description": "sim2real documented entity"})
_SETTLED = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _template(api_name: str, location: dict) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Api": {
                "Type": "AWS::ApiGateway::RestApi",
                "Properties": {
                    "Name": api_name,
                    "EndpointConfiguration": {"Types": ["REGIONAL"]},
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            },
            "Doc": {
                "Type": "AWS::ApiGateway::DocumentationPart",
                "Properties": {
                    "RestApiId": {"Ref": "Api"},
                    "Location": location,
                    "Properties": _DOC_BODY,
                },
            },
        },
    })


def _settle(cfn, stack: str) -> str:
    """Poll the stack until it leaves every in-progress status; return the settled status."""
    deadline = time.monotonic() + 600
    while True:
        status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        if status in _SETTLED:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack} still {status!r} after 600 s")
        time.sleep(5)


def _physical(cfn, stack: str, logical: str) -> str:
    detail = cfn.describe_stack_resource(StackName=stack, LogicalResourceId=logical)
    return detail["StackResourceDetail"]["PhysicalResourceId"]


def _drop_stack(cfn, stack: str) -> None:
    """Delete the stack and wait until DescribeStacks no longer finds it."""
    cfn.delete_stack(StackName=stack)
    deadline = time.monotonic() + 600
    while True:
        try:
            status = cfn.describe_stacks(StackName=stack)["Stacks"][0]["StackStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ValidationError":
                return
            raise
        if status == "DELETE_COMPLETE":
            return
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"stack {stack} did not delete: {status!r}")
        time.sleep(5)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Moving a stack's DocumentationPart to another Location mints a new part and removes the
    old one, while the RestApi it documents is kept: Location is create-only.
    """
    cfn = ctx.client("cloudformation")
    apigw = ctx.client("apigateway")
    stack = ctx.unique_name("sim2real-xsvc-docloc-")
    api_name = ctx.unique_name("sim2real-xsvc-docloc-api-")

    cfn.create_stack(
        StackName=stack,
        TemplateBody=_template(api_name, {"Type": "API"}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    ctx.on_cleanup(lambda: _drop_stack(cfn, stack))
    status = _settle(cfn, stack)
    assert status == "CREATE_COMPLETE", f"stack create settled at {status!r}"

    api_id = _physical(cfn, stack, "Api")
    first_id = _physical(cfn, stack, "Doc")
    first = apigw.get_documentation_part(restApiId=api_id, documentationPartId=first_id)
    assert first["location"]["type"] == "API", f"first part location {first['location']!r}"
    assert json.loads(first["properties"]) == json.loads(_DOC_BODY), (
        f"first part properties {first['properties']!r}"
    )

    cfn.update_stack(
        StackName=stack, TemplateBody=_template(api_name, {"Type": "RESOURCE", "Path": "/"})
    )
    status = _settle(cfn, stack)
    assert status == "UPDATE_COMPLETE", f"stack update settled at {status!r}"

    second_id = _physical(cfn, stack, "Doc")
    assert second_id != first_id, "the Location change kept the same documentation part id"
    assert _physical(cfn, stack, "Api") == api_id, "the RestApi was replaced along with the part"

    second = apigw.get_documentation_part(restApiId=api_id, documentationPartId=second_id)
    assert second["location"]["type"] == "RESOURCE" and second["location"].get("path") == "/", (
        f"replacement part location {second['location']!r}, expected RESOURCE at /"
    )
    assert json.loads(second["properties"]) == json.loads(_DOC_BODY), (
        f"replacement part properties {second['properties']!r}"
    )

    got = _refusal(
        lambda: apigw.get_documentation_part(restApiId=api_id, documentationPartId=first_id)
    )
    assert got == ("NotFoundException", "Invalid Documentation part identifier specified"), (
        f"reading the replaced part returned {got!r}"
    )
    api_level = apigw.get_documentation_parts(restApiId=api_id, type="API")["items"]
    assert api_level == [], f"API-level parts left after the move: {len(api_level)}"

    _drop_stack(cfn, stack)
    pages = apigw.get_paginator("get_rest_apis").paginate()
    remaining = {a["id"] for page in pages for a in page.get("items", [])}
    assert api_id not in remaining, "the stack delete left its RestApi listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
