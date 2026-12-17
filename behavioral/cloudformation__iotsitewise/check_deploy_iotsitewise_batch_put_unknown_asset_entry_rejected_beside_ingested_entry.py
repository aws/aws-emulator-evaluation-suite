"""deploy-iotsitewise-batch-put-unknown-asset-entry-rejected-beside-ingested-entry."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-iotsitewise-batch-put-unknown-asset-entry-rejected-beside-ingested-entry"
GROUP = "deploy"
SERVICES = ["cloudformation", "iotsitewise"]

# CloudFormation helpers

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget
def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


def expect_error(fn, code, message, undo=None):
    """Assert ``fn()`` raises exactly ``(code, message)``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        got = (exc.response["Error"].get("Code"), exc.response["Error"].get("Message"))
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

# A well-formed asset id no request in this check ever creates.
_UNKNOWN_ASSET = "4f1e2d3c-5b6a-4978-8a9b-0c1d2e3f4a5b"
_READING = 21.5
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _template(model_name, asset_name):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Model": {"Type": "AWS::IoTSiteWise::AssetModel", "Properties": {
                "AssetModelName": model_name,
                "AssetModelProperties": [{
                    "LogicalId": "inletTemperature",
                    "Name": "InletTemperature",
                    "DataType": "DOUBLE",
                    "Unit": "Celsius",
                    "Type": {"TypeName": "Measurement"},
                }],
            }},
            "Asset": {"Type": "AWS::IoTSiteWise::Asset", "Properties": {
                "AssetName": asset_name,
                "AssetModelId": {"Ref": "Model"},
            }},
        },
        "Outputs": {
            "AssetRef": {"Value": {"Ref": "Asset"}},
            "AssetModelRef": {"Value": {"Ref": "Model"}},
        },
    })


def _entry(entry_id, asset_id, property_id, seconds):
    return {
        "entryId": entry_id,
        "assetId": asset_id,
        "propertyId": property_id,
        "propertyValues": [{
            "value": {"doubleValue": _READING},
            "timestamp": {"timeInSeconds": seconds, "offsetInNanos": 0},
            "quality": "GOOD",
        }],
    }


def _latest(sw, asset_id, property_id):
    return sw.get_asset_property_value(
        assetId=asset_id, propertyId=property_id
    ).get("propertyValue")


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes",
      "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A batch put to a stack-declared asset ingests its own entry and fails only the unknown one.

    The entry naming an asset that does not exist comes back ResourceNotFoundException with its
    timestamp, while the sibling entry's value is the property's latest value.
    """
    cf = ctx.client("cloudformation")
    sw = ctx.client("iotsitewise")
    stack = ctx.unique_name("sim2real-xsvc-swbp-")
    model_name = ctx.unique_name("sim2real-xsvc-swbp-model-")
    asset_name = ctx.unique_name("sim2real-xsvc-swbp-asset-")

    stack_id = create_stack(ctx, cf, stack, _template(model_name, asset_name))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    asset_id = out["AssetRef"]
    assert re.fullmatch(_UUID, asset_id), f"asset id of length {len(asset_id)} is not a UUID"

    asset = sw.describe_asset(assetId=asset_id)
    assert (asset["assetName"], asset["assetModelId"], asset["assetStatus"]["state"]) == (
        asset_name, out["AssetModelRef"], "ACTIVE"
    ), f"asset reads {asset['assetName']!r}, {asset['assetModelId']!r}, {asset['assetStatus']!r}"
    props = {p["name"]: p for p in asset["assetProperties"]}
    assert sorted(props) == ["InletTemperature"], f"asset properties {sorted(props)!r}"
    property_id = props["InletTemperature"]["id"]
    assert re.fullmatch(_UUID, property_id), (
        f"property id of length {len(property_id)} is not a UUID"
    )

    seconds = int(time.time())
    resp = sw.batch_put_asset_property_value(entries=[
        _entry("known", asset_id, property_id, seconds),
        _entry("unknown", _UNKNOWN_ASSET, property_id, seconds),
    ])
    failed = [(e["entryId"], [(x["errorCode"], x["errorMessage"],
                               [t["timeInSeconds"] for t in x["timestamps"]])
                              for x in e["errors"]])
              for e in resp["errorEntries"]]
    message = f"Property not found (Property Id = {property_id}, Asset Id = {_UNKNOWN_ASSET})"
    want = [("unknown", [("ResourceNotFoundException", message, [seconds])])]
    assert failed == want, f"error entries {failed!r}, expected {want!r}"

    # The accepted entry is readable as the property's latest value once ingestion settles.
    latest = until(lambda: _latest(sw, asset_id, property_id), bool, timeout_s=120.0)
    got = (latest["value"].get("doubleValue"), latest["timestamp"]["timeInSeconds"],
           latest.get("quality"))
    assert got == (_READING, seconds, "GOOD"), f"latest value {got!r}"

    # The unknown asset was never created by the refused entry.
    never = ("ResourceNotFoundException", f"Asset with ID {_UNKNOWN_ASSET} not found")
    expect_error(lambda: sw.describe_asset(assetId=_UNKNOWN_ASSET), *never)

    # Deleting the stack removes the asset that took the reading.
    delete_stack(cf, stack_id)
    gone = ("ResourceNotFoundException", f"Asset with ID {asset_id} not found")
    expect_error(lambda: sw.describe_asset(assetId=asset_id), *gone)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
