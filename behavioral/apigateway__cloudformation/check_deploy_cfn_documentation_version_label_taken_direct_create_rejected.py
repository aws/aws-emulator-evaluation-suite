"""deploy-cfn-documentation-version-label-taken-direct-create-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-documentation-version-label-taken-direct-create-rejected"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]

#: Bounds on each poll; a hung stack fails with its last status.
_STACK_WAIT_S = 600.0
_POLL_S = 3.0

_STACK_LABEL = "release-1"
_FREE_LABEL = "release-2"


def _versioned_api_template(api_name: str, note: str, tag_value: str) -> str:
    """A REGIONAL REST API with an API-level documentation part and the stack's version label."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Api": {
                "Type": "AWS::ApiGateway::RestApi",
                "Properties": {
                    "Name": api_name,
                    "EndpointConfiguration": {"Types": ["REGIONAL"]},
                    "Tags": [{"Key": "sim2real", "Value": tag_value}],
                },
            },
            "Overview": {
                "Type": "AWS::ApiGateway::DocumentationPart",
                "Properties": {
                    "RestApiId": {"Ref": "Api"},
                    "Location": {"Type": "API"},
                    "Properties": json.dumps({"summary": "stack documentation"}),
                },
            },
            "Release": {
                "Type": "AWS::ApiGateway::DocumentationVersion",
                "DependsOn": "Overview",
                "Properties": {
                    "RestApiId": {"Ref": "Api"},
                    "DocumentationVersion": _STACK_LABEL,
                    "Description": note,
                },
            },
        },
    })


def _settled_status(cfn, stack_id: str) -> str:
    """Poll DescribeStacks until the stack's status is no longer an *_IN_PROGRESS one."""
    deadline = time.monotonic() + _STACK_WAIT_S
    while True:
        status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if not status.endswith("_IN_PROGRESS"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack still {status!r} after {_STACK_WAIT_S:.0f}s")
        time.sleep(_POLL_S)


def _failed_events(cfn, stack_id: str) -> list:
    """(logical id, status) of every *_FAILED stack event, to name what broke."""
    pages = cfn.get_paginator("describe_stack_events").paginate(StackName=stack_id)
    return [(e["LogicalResourceId"], e["ResourceStatus"])
            for page in pages for e in page["StackEvents"]
            if e["ResourceStatus"].endswith("_FAILED")]


def _remove_stack(cfn, stack_id: str) -> None:
    """Delete the stack by id and wait; anything but DELETE_COMPLETE raises."""
    cfn.delete_stack(StackName=stack_id)
    status = _settled_status(cfn, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}: {_failed_events(cfn, stack_id)!r}")




def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _versions(apigw, api_id: str) -> dict:
    """Label -> description of every documentation version of the API, all pages read."""
    pages = apigw.get_paginator("get_documentation_versions").paginate(restApiId=api_id)
    return {v["version"]: v.get("description") for page in pages for v in page["items"]}


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A CloudFormation documentation version holds its label on the API it snapshots.

    A direct CreateDocumentationVersion of that label is refused with ConflictException and leaves
    the stack's version as templated, while a free label on the same API is created.
    """
    cfn = ctx.client("cloudformation")
    apigw = ctx.client("apigateway")
    stack_name = ctx.unique_name("sim2real-xsvc-doctaken-")
    note = ctx.unique_name("sim2real-xsvc-doctaken-note-")

    stack_id = cfn.create_stack(
        StackName=stack_name,
        TemplateBody=_versioned_api_template(ctx.unique_name("sim2real-xsvc-doctaken-api-"), note,
                                             stack_name),
        Tags=[{"Key": "sim2real", "Value": stack_name}],
    )["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cfn, stack_id))
    status = _settled_status(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"create ended {status!r}: {_failed_events(cfn, stack_id)!r}"
    api_id = cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId="Api"
    )["StackResourceDetail"]["PhysicalResourceId"]
    assert _versions(apigw, api_id) == {_STACK_LABEL: note}, (
        f"versions after create: {sorted(_versions(apigw, api_id))!r}, expected the stack's label"
    )

    try:
        clash = apigw.create_documentation_version(
            restApiId=api_id, documentationVersion=_STACK_LABEL, description="direct copy")
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
    else:
        ctx.on_cleanup(_teardown(lambda: apigw.delete_documentation_version(
            restApiId=api_id, documentationVersion=_STACK_LABEL), "NotFoundException"))
        raise AssertionError(f"a second version with the stack's label was created: {clash!r}")
    want = ("ConflictException", f"Documentation version {_STACK_LABEL} already exists.")
    assert got == want, f"CreateDocumentationVersion of the taken label: {got!r}, expected {want!r}"
    held = apigw.get_documentation_version(restApiId=api_id, documentationVersion=_STACK_LABEL)
    assert held.get("description") == note, (
        f"the refused create changed the stack's version description to {held.get('description')!r}"
    )

    apigw.create_documentation_version(
        restApiId=api_id, documentationVersion=_FREE_LABEL, description="direct release")
    ctx.on_cleanup(_teardown(lambda: apigw.delete_documentation_version(
        restApiId=api_id, documentationVersion=_FREE_LABEL), "NotFoundException"))
    want = {_STACK_LABEL: note, _FREE_LABEL: "direct release"}
    got = _versions(apigw, api_id)
    assert got == want, f"versions after the free label: {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
