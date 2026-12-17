"""deploy-cfn-textract-adapter-replacement-keeping-name-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-textract-adapter-replacement-keeping-name-rejected"
GROUP = "deploy"
SERVICES = ["cloudformation", "textract"]

_BUDGET_S = 600.0
_FINAL = {
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "UPDATE_COMPLETE", "UPDATE_FAILED", "UPDATE_ROLLBACK_COMPLETE", "UPDATE_ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED",
}


def _body(name: str, features: list[str], note: str) -> str:
    """A stack of one adapter called ``name`` with the given feature list and description."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Extractor": {
                "Type": "AWS::Textract::Adapter",
                "Properties": {
                    "AdapterName": name,
                    "FeatureTypes": features,
                    "AutoUpdate": "DISABLED",
                    "Description": note,
                    "Tags": [{"Key": "sim2real", "Value": CHECK}],
                },
            }
        },
        "Outputs": {"AdapterId": {"Value": {"Fn::GetAtt": ["Extractor", "AdapterId"]}}},
    })


def _wait_final(cf, stack_id: str) -> str:
    """The stack's status once it is terminal."""
    stop_at = time.monotonic() + _BUDGET_S
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in _FINAL:
            return status
        if time.monotonic() > stop_at:
            raise AssertionError(f"stack still {status!r} after {_BUDGET_S:.0f}s")
        time.sleep(2.0)


def _delete(cf, stack_id: str) -> None:
    """Delete the stack and wait for DELETE_COMPLETE; any other end raises."""
    try:
        cf.delete_stack(StackName=stack_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ValidationError":
            return  # the stack id no longer resolves: nothing left to delete
        raise
    status = _wait_final(cf, stack_id)
    if status != "DELETE_COMPLETE":
        raise AssertionError(f"stack delete ended {status!r}")


def _adapter_id(cf, stack_id: str) -> str:
    outputs = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["Outputs"]
    found = {o["OutputKey"]: o["OutputValue"] for o in outputs}["AdapterId"]
    assert re.fullmatch(r"[a-zA-Z0-9-]{12,1011}", found), f"AdapterId shape: {found!r}"
    return found


def _failed_rows(cf, stack_id: str) -> list[tuple[str, str]]:
    """``(logical id, status)`` of each FAILED resource event, oldest first."""
    pages = cf.get_paginator("describe_stack_events").paginate(StackName=stack_id)
    rows = [
        (e["LogicalResourceId"], e["ResourceStatus"])
        for page in pages for e in page["StackEvents"]
        if e["ResourceStatus"].endswith("_FAILED") and e["LogicalResourceId"] != e["StackName"]
    ]
    return rows[::-1]


def _name_conflict(tx, name: str) -> tuple[str, str]:
    """``(code, message)`` of CreateAdapter for a name already in use; a success raises."""
    try:
        made = tx.create_adapter(AdapterName=name, FeatureTypes=["QUERIES"], AutoUpdate="DISABLED")
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    tx.delete_adapter(AdapterId=made["AdapterId"])
    raise AssertionError("CreateAdapter accepted a second adapter under a name already in use")


def _ids_called(tx, name: str) -> list[str]:
    pages = tx.get_paginator("list_adapters").paginate()
    return sorted(
        a["AdapterId"] for page in pages for a in page["Adapters"] if a["AdapterName"] == name
    )


@tags("axis:rejection", "cap:c3", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Adapter names are unique, so a FeatureTypes change that replaces an adapter under the same
    name fails and rolls back, leaving the original adapter in place; with a new name it succeeds.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-textract-adapter.html
    """
    cf = ctx.client("cloudformation")
    tx = ctx.client("textract")
    name = ctx.unique_name("sim2real-xsvc-keepname-")

    stack_id = cf.create_stack(
        StackName=ctx.unique_name("sim2real-xsvc-keepname-stack-"),
        TemplateBody=_body(name, ["QUERIES"], "first deploy"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["StackId"]
    ctx.on_cleanup(lambda sid=stack_id: _delete(cf, sid))
    status = _wait_final(cf, stack_id)
    assert status == "CREATE_COMPLETE", f"first deploy ended {status!r}"
    original = _adapter_id(cf, stack_id)

    cf.update_stack(
        StackName=stack_id, TemplateBody=_body(name, ["QUERIES", "QUERIES"], "same name")
    )
    status = _wait_final(cf, stack_id)
    rows = _failed_rows(cf, stack_id)
    assert (status, rows) == ("UPDATE_ROLLBACK_COMPLETE", [("Extractor", "UPDATE_FAILED")]), (
        f"the same-name replacement ended {status!r} with failed resource events {rows!r}"
    )
    assert _adapter_id(cf, stack_id) == original, "the rolled-back stack names another adapter"
    kept = tx.get_adapter(AdapterId=original)
    assert (kept["AdapterName"], kept["FeatureTypes"], kept["Description"]) == (
        name, ["QUERIES"], "first deploy"
    ), f"after the rollback the original adapter reads {kept!r}"
    assert _ids_called(tx, name) == [original], (
        "ListAdapters does not hold exactly the original adapter under its name"
    )
    conflict = _name_conflict(tx, name)
    assert conflict == ("ConflictException", "Adapter name already exists."), (
        f"CreateAdapter under the name the stack's adapter holds answered {conflict!r}"
    )

    renamed = ctx.unique_name("sim2real-xsvc-keepname-new-")
    cf.update_stack(
        StackName=stack_id, TemplateBody=_body(renamed, ["QUERIES", "QUERIES"], "new name")
    )
    status = _wait_final(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"the replacement under a new name ended {status!r}"
    replacement = _adapter_id(cf, stack_id)
    assert replacement != original, "the replacement kept the original adapter id"
    assert tx.get_adapter(AdapterId=replacement)["AdapterName"] == renamed, (
        "the replacement adapter does not carry the new name"
    )
    assert (_ids_called(tx, name), _ids_called(tx, renamed)) == ([], [replacement]), (
        "ListAdapters still holds the original adapter or misses the replacement"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
