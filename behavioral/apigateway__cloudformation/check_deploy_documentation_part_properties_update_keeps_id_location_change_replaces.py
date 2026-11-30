"""deploy-documentation-part-properties-update-keeps-id-location-change-replaces."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-documentation-part-properties-update-keeps-id-location-change-replaces"
GROUP = "deploy"
SERVICES = ["apigateway", "cloudformation"]

_CREATED = {"CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED"}
_UPDATED = {"UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
            "UPDATE_FAILED"}
_DELETED = {"DELETE_COMPLETE", "DELETE_FAILED"}
_API_ID = re.compile(r"^[a-z0-9]{10}$")
_PART_ID = re.compile(r"^[a-z0-9]{6}$")
_ANY = object()


def _settle(cfn, stack_id: str, done: set, stale=_ANY, budget_s: float = 300.0) -> str:
    """Read the stack every 2 s until its status is in ``done``; raise once the budget is spent.

    With ``stale`` given, a read whose LastUpdatedTime still equals it predates the update.
    """
    limit = time.monotonic() + budget_s
    while True:
        stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
        status = stack["StackStatus"]
        if status in done and (stale is _ANY or stack.get("LastUpdatedTime") != stale):
            return status
        if time.monotonic() > limit:
            raise AssertionError(f"stack stayed {status!r} for {budget_s:.0f}s")
        time.sleep(2)


def _drop(cfn, stack_id: str) -> None:
    """Delete the stack and require DELETE_COMPLETE."""
    status = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status != "DELETE_IN_PROGRESS":
        _settle(cfn, stack_id, _CREATED | _UPDATED)
    cfn.delete_stack(StackName=stack_id)
    status = _settle(cfn, stack_id, _DELETED)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _doc(api_name: str, text: str, location: dict) -> str:
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Api": {"Type": "AWS::ApiGateway::RestApi",
                    "Properties": {"Name": api_name,
                                   "EndpointConfiguration": {"Types": ["REGIONAL"]}}},
            "Part": {"Type": "AWS::ApiGateway::DocumentationPart",
                     "Properties": {"RestApiId": {"Ref": "Api"}, "Location": location,
                                    "Properties": json.dumps({"summary": text})}},
        },
        "Outputs": {
            "ApiId": {"Value": {"Ref": "Api"}},
            "PartId": {"Value": {"Fn::GetAtt": ["Part", "DocumentationPartId"]}},
        },
    })


def _outputs(cfn, stack_id: str) -> dict:
    stack = cfn.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def _parts(apigw, api_id: str) -> list:
    pages = apigw.get_paginator("get_documentation_parts").paginate(restApiId=api_id)
    return [(p["id"], p["location"], json.loads(p["properties"]))
            for page in pages for p in page["items"]]


@tags("axis:happy-path", "cap:c4", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack update to a DocumentationPart's Properties keeps its DocumentationPartId.

    Changing its Location replaces it: GetAtt names a new id and the old one is NotFound.
    """
    cfn = ctx.client("cloudformation")
    apigw = ctx.client("apigateway")
    name = ctx.unique_name("sim2real-docupd-")
    first, second = ctx.unique_name("sim2real-docupd-a-"), ctx.unique_name("sim2real-docupd-b-")
    api_loc = {"Type": "API"}
    root_loc = {"Type": "RESOURCE", "Path": "/"}

    holder = {}
    ctx.on_cleanup(lambda: "id" in holder and _drop(cfn, holder["id"]))
    holder["id"] = cfn.create_stack(StackName=name, TemplateBody=_doc(name, first, api_loc),
                                    Tags=[{"Key": "sim2real", "Value": name}])["StackId"]
    stack_id = holder["id"]
    status = _settle(cfn, stack_id, _CREATED)
    assert status == "CREATE_COMPLETE", f"create ended {status!r}"
    out = _outputs(cfn, stack_id)
    api_id, part_id = out["ApiId"], out["PartId"]
    assert _API_ID.match(api_id), f"Ref of the RestApi is not an API id: {len(api_id)} chars"
    assert _PART_ID.match(part_id), f"GetAtt DocumentationPartId is not a part id: {part_id!r}"
    got = _parts(apigw, api_id)
    assert got == [(part_id, {"type": "API"}, {"summary": first})], f"parts after create {got!r}"

    before = cfn.describe_stacks(StackName=stack_id)["Stacks"][0].get("LastUpdatedTime")
    cfn.update_stack(StackName=stack_id, TemplateBody=_doc(name, second, api_loc))
    status = _settle(cfn, stack_id, _UPDATED, before)
    assert status == "UPDATE_COMPLETE", f"Properties update ended {status!r}"
    kept = _outputs(cfn, stack_id)["PartId"]
    assert kept == part_id, "GetAtt DocumentationPartId changed on a Properties-only update"
    read = apigw.get_documentation_part(restApiId=api_id, documentationPartId=part_id)
    assert json.loads(read["properties"]) == {"summary": second}, (
        f"the kept part reads {read['properties']!r}, expected the updated summary"
    )

    before = cfn.describe_stacks(StackName=stack_id)["Stacks"][0].get("LastUpdatedTime")
    cfn.update_stack(StackName=stack_id, TemplateBody=_doc(name, second, root_loc))
    status = _settle(cfn, stack_id, _UPDATED, before)
    assert status == "UPDATE_COMPLETE", f"Location update ended {status!r}"
    fresh = _outputs(cfn, stack_id)["PartId"]
    assert _PART_ID.match(fresh), f"GetAtt DocumentationPartId is not a part id: {fresh!r}"
    assert fresh != part_id, "GetAtt DocumentationPartId kept its value across a Location change"
    got = _parts(apigw, api_id)
    want = [(fresh, {"type": "RESOURCE", "path": "/"}, {"summary": second})]
    assert got == want, f"parts after the Location change {got!r}, expected {want!r}"
    try:
        stale = apigw.get_documentation_part(restApiId=api_id, documentationPartId=part_id)
    except ClientError as exc:
        err = (exc.response["Error"]["Code"],
               exc.response["Error"]["Message"].replace(part_id, "<part>"))
    else:
        raise AssertionError(f"the replaced part still answers: {stale.get('location')!r}")
    want_err = ("NotFoundException", "Invalid Documentation part identifier specified")
    assert err == want_err, f"reading the replaced part gave {err!r}, expected {want_err!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
