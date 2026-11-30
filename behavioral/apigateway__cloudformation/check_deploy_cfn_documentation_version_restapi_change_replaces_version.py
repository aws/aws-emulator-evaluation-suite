"""deploy-cfn-documentation-version-restapi-change-replaces-version."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-documentation-version-restapi-change-replaces-version"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]

#: Bounds on each poll; a hung stack or change set fails with its last status.
_STACK_WAIT_S = 600.0
_CHANGE_SET_WAIT_S = 180.0
_POLL_S = 3.0

_LABEL = "edition-1"


def _two_api_template(names: dict, owner: str, tag_value: str) -> str:
    """Two REGIONAL REST APIs, each documented; one version snapshot on the API named *owner*."""
    resources: dict = {}
    for logical, api_name in names.items():
        resources[logical] = {
            "Type": "AWS::ApiGateway::RestApi",
            "Properties": {
                "Name": api_name,
                "EndpointConfiguration": {"Types": ["REGIONAL"]},
                "Tags": [{"Key": "sim2real", "Value": tag_value}],
            },
        }
        resources[f"{logical}Doc"] = {
            "Type": "AWS::ApiGateway::DocumentationPart",
            "Properties": {
                "RestApiId": {"Ref": logical},
                "Location": {"Type": "API"},
                "Properties": json.dumps({"summary": f"about {api_name}"}),
            },
        }
    resources["Snapshot"] = {
        "Type": "AWS::ApiGateway::DocumentationVersion",
        # Both APIs carry their part before any version snapshots one of them.
        "DependsOn": [f"{logical}Doc" for logical in names],
        "Properties": {"RestApiId": {"Ref": owner}, "DocumentationVersion": _LABEL},
    }
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources})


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


def _discard_change_set(cfn, cs_id: str) -> None:
    """Delete a change set never executed; an executed one is removed with its stack."""
    try:
        cs = cfn.describe_change_set(ChangeSetName=cs_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ChangeSetNotFound":
            return
        raise
    if cs["ExecutionStatus"] != "EXECUTE_COMPLETE":
        cfn.delete_change_set(ChangeSetName=cs_id)


def _physical_id(cfn, stack_id: str, logical_id: str) -> str:
    return cfn.describe_stack_resource(
        StackName=stack_id, LogicalResourceId=logical_id
    )["StackResourceDetail"]["PhysicalResourceId"]


def _planned_change(ctx, cfn, stack_id: str, body: str, logical_id: str) -> dict:
    """Create an UPDATE change set, wait until it is ready, execute it; the plan for one resource."""
    name = ctx.unique_name("sim2real-xsvc-cs-")
    cs_id = cfn.create_change_set(
        StackName=stack_id, ChangeSetName=name, TemplateBody=body, ChangeSetType="UPDATE"
    )["Id"]
    ctx.on_cleanup(lambda: _discard_change_set(cfn, cs_id))
    deadline = time.monotonic() + _CHANGE_SET_WAIT_S
    while True:
        cs = cfn.describe_change_set(ChangeSetName=cs_id)
        if cs["Status"] not in ("CREATE_PENDING", "CREATE_IN_PROGRESS"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"change set still {cs['Status']!r} after {_CHANGE_SET_WAIT_S}s")
        time.sleep(_POLL_S)
    assert cs["Status"] == "CREATE_COMPLETE", (
        f"change set ended {cs['Status']!r}: {cs.get('StatusReason')!r}"
    )
    plans = [c["ResourceChange"] for c in cs["Changes"]
             if c["ResourceChange"]["LogicalResourceId"] == logical_id]
    assert len(plans) == 1, f"change set plans {len(plans)} changes to {logical_id}: {cs['Changes']!r}"
    cfn.execute_change_set(ChangeSetName=cs_id)
    status = _settled_status(cfn, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {_failed_events(cfn, stack_id)!r}"
    )
    return plans[0]


def _refusal(fn) -> tuple:
    """(Error.Code, Error.Message) of the call; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {result!r}")



def _labels(apigw, api_id: str) -> list:
    pages = apigw.get_paginator("get_documentation_versions").paginate(restApiId=api_id)
    return [v["version"] for page in pages for v in page["items"]]


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation",
      "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Pointing a CloudFormation documentation version at another REST API replaces it.

    The plan marks RestApiId as always recreating; the label then lives on the new API only, and
    the first API answers NotFoundException for it.
    """
    cfn = ctx.client("cloudformation")
    apigw = ctx.client("apigateway")
    stack_name = ctx.unique_name("sim2real-xsvc-docmove-")
    names = {"Origin": ctx.unique_name("sim2real-xsvc-docmove-from-"),
             "Target": ctx.unique_name("sim2real-xsvc-docmove-to-")}

    stack_id = cfn.create_stack(
        StackName=stack_name, TemplateBody=_two_api_template(names, "Origin", stack_name),
        Tags=[{"Key": "sim2real", "Value": stack_name}],
    )["StackId"]
    ctx.on_cleanup(lambda: _remove_stack(cfn, stack_id))
    status = _settled_status(cfn, stack_id)
    assert status == "CREATE_COMPLETE", f"create ended {status!r}: {_failed_events(cfn, stack_id)!r}"

    origin, target = _physical_id(cfn, stack_id, "Origin"), _physical_id(cfn, stack_id, "Target")
    assert _physical_id(cfn, stack_id, "Snapshot") == f"{_LABEL}|{origin}", (
        "the version's physical id must be '<label>|<api id>' of the first API"
    )
    got = (_labels(apigw, origin), _labels(apigw, target))
    assert got == ([_LABEL], []), f"(first API, second API) versions after create: {got!r}"

    plan = _planned_change(ctx, cfn, stack_id, _two_api_template(names, "Target", stack_name),
                           "Snapshot")
    got = (plan["Action"], plan["Replacement"],
           sorted({(d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
                   for d in plan["Details"]}))
    want = ("Modify", "True", [("RestApiId", "Always")])
    assert got == want, f"planned change to the version: {got!r}, expected {want!r}"

    moved = _physical_id(cfn, stack_id, "Snapshot")
    assert moved == f"{_LABEL}|{target}", (
        "after the update the version's physical id must name the second API; "
        f"it names the {'first' if moved.endswith(origin) else 'unexpected'} one"
    )
    kept = {logical: _physical_id(cfn, stack_id, logical) for logical in names}
    assert kept == {"Origin": origin, "Target": target}, "neither REST API may be replaced"

    snap = apigw.get_documentation_version(restApiId=target, documentationVersion=_LABEL)
    assert snap["version"] == _LABEL, f"GetDocumentationVersion on the second API: {snap!r}"
    got = _refusal(lambda: apigw.get_documentation_version(
        restApiId=origin, documentationVersion=_LABEL))
    want = ("NotFoundException", "Invalid Documentation version specified")
    assert got == want, f"the first API answered {got!r} for the moved label, expected {want!r}"
    got = (_labels(apigw, origin), _labels(apigw, target))
    assert got == ([], [_LABEL]), f"(first API, second API) versions after the move: {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
