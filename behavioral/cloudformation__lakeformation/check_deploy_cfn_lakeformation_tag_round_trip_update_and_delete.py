"""deploy-cfn-lakeformation-tag-round-trip-update-and-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-lakeformation-tag-round-trip-update-and-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "lakeformation"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; a ``key`` the output lacks fails."""
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it."""
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice."""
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


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError; a success past the deadline fails."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)``; return it, or fail past the deadline."""
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by ``name``; a name never accepted is a no-op."""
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
    """CreateStack tagged with the stack name, its delete registered before the call."""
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
    """Assert ``fn()`` raises exactly ``(code, message)``; on success, ``undo(result)`` first."""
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

_ABSENT = ("EntityNotFoundException", "Tag key does not exist")


def _lf_tag_template(key, values):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Classification": {"Type": "AWS::LakeFormation::Tag", "Properties": {
            "CatalogId": {"Ref": "AWS::AccountId"},
            "TagKey": key,
            "TagValues": values,
        }}},
        "Outputs": {"TagRef": {"Value": {"Ref": "Classification"}}},
    })


def _listed_values(lf, catalog, key):
    """The values ListLFTags reports for ``key``, one list per matching row."""
    rows = paginate(lf, "list_lf_tags", "LFTags", CatalogId=catalog)
    return [sorted(r["TagValues"]) for r in rows if r["TagKey"] == key]


def _read_tag(lf, catalog, key):
    got = lf.get_lf_tag(CatalogId=catalog, TagKey=key)
    return {"CatalogId": got["CatalogId"], "TagKey": got["TagKey"],
            "TagValues": sorted(got["TagValues"])}


# requires:lakeformation-admin: only a data lake administrator may create an LF-tag.
@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control",
      "requires:lakeformation-admin")
def run(ctx) -> None:
    """A CloudFormation LF-tag reads back through Lake Formation, updates its values in place, and
    is gone once the stack is deleted.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lakeformation-tag.html
    """
    cf = ctx.client("cloudformation")
    lf = ctx.client("lakeformation")
    stack = ctx.unique_name("sim2real-cfnlftag-rt-")
    key = ctx.unique_name("sim2real-lftag-rt-")

    stack_id = create_stack(ctx, cf, stack, _lf_tag_template(key, ["public", "internal"]))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    ref = stack_outputs(cf, stack_id)["TagRef"]
    assert ref == key, f"Ref of the LF-tag is {ref!r}, expected the TagKey {key!r}"

    # The Ref against the catalog's own listing, then the read handler's GetLFTag by that key.
    listed = until(lambda: _listed_values(lf, ctx.account, ref), bool)
    assert listed == [["internal", "public"]], f"ListLFTags rows for {key!r}: {listed!r}"
    got = _read_tag(lf, ctx.account, ref)
    assert got == {"CatalogId": ctx.account, "TagKey": key,
                   "TagValues": ["internal", "public"]}, f"GetLFTag returned {got!r}"

    # TagValues updates without interruption: the same key now allows exactly the new set.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_lf_tag_template(key, ["public", "restricted"]))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"value update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    updated = until(lambda: _read_tag(lf, ctx.account, key),
                    lambda r: r["TagValues"] != ["internal", "public"])
    assert updated == {"CatalogId": ctx.account, "TagKey": key,
                       "TagValues": ["public", "restricted"]}, f"after update {updated!r}"
    replaced = [e["ResourceStatus"] for e in stack_events(cf, stack_id)
                if e["LogicalResourceId"] == "Classification"
                and e["ResourceStatus"].startswith("DELETE")]
    assert replaced == [], f"the in-place value update deleted the tag: {replaced!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: lf.get_lf_tag(CatalogId=ctx.account, TagKey=key))
    expect_error(lambda: lf.get_lf_tag(CatalogId=ctx.account, TagKey=key), *_ABSENT)
    gone = until(lambda: _listed_values(lf, ctx.account, key), lambda r: r == [])
    assert gone == [], f"ListLFTags still lists the deleted key: {gone!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
