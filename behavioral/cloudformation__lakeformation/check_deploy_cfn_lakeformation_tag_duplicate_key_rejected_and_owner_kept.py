"""deploy-cfn-lakeformation-tag-duplicate-key-rejected-and-owner-kept."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-cfn-lakeformation-tag-duplicate-key-rejected-and-owner-kept"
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


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


# ---- Check-specific: the template, then run(). ----

_CONFLICT = ("Owner", "NAME_CONFLICT_VALIDATION", "FAILED", "FAIL",
             "Resource of type 'AWS::LakeFormation::Tag' with identifier '<name>' already exists.",
             "/Resources/Owner")


def _key_template(key, values):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Owner": {"Type": "AWS::LakeFormation::Tag", "Properties": {
            "TagKey": key, "TagValues": values}}},
    })


def _values(lf, account, key):
    return sorted(lf.get_lf_tag(CatalogId=account, TagKey=key)["TagValues"])


# requires:lakeformation-admin: only a data lake administrator may create an LF-tag.
@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control",
      "requires:lakeformation-admin")
def run(ctx) -> None:
    """A second stack declaring an LF-tag key that already exists fails early validation and rolls
    back, and the first stack's LF-tag keeps its values through that rollback.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lakeformation-tag.html
    """
    cf = ctx.client("cloudformation")
    lf = ctx.client("lakeformation")
    key = ctx.unique_name("sim2real-lfowner-")

    # Positive control: the key is free, so the first stack creates it.
    first = create_stack(ctx, cf, ctx.unique_name("sim2real-cfnlfdup-first-"),
                         _key_template(key, ["east", "west"]))
    status = wait_stack(cf, first)
    assert status == "CREATE_COMPLETE", (
        f"first stack ended {status!r}: {decisive_rows(stack_events(cf, first))!r}"
    )
    assert _values(lf, ctx.account, key) == ["east", "west"], (
        f"first LF-tag reads {_values(lf, ctx.account, key)!r}"
    )

    # The break: the same key again, with other values, from a second stack.
    second_name = ctx.unique_name("sim2real-cfnlfdup-second-")
    second = create_stack(ctx, cf, second_name, _key_template(key, ["north"]))
    status = wait_stack(cf, second)
    assert status == "ROLLBACK_COMPLETE", (
        f"duplicate-key stack ended {status!r}: {decisive_rows(stack_events(cf, second))!r}"
    )
    # Refused by early validation on the key, before any resource handler ran.
    rows = [r[:4] + (masked(r[4] or "", ctx.account, key),) + r[5:]
            for r in validation_rows(cf, second)]
    assert rows == [_CONFLICT], f"validation rows {rows!r}, expected {[_CONFLICT]!r}"
    owner_rows = [e["ResourceStatus"] for e in stack_events(cf, second)
                  if e["LogicalResourceId"] == "Owner"]
    assert owner_rows == [], f"the conflicting tag reached its handler: {owner_rows!r}"

    # The first stack's LF-tag survives the second stack's rollback, unchanged.
    assert _values(lf, ctx.account, key) == ["east", "west"], (
        f"after the refused duplicate the LF-tag reads {_values(lf, ctx.account, key)!r}"
    )
    first_status = cf.describe_stacks(StackName=first)["Stacks"][0]["StackStatus"]
    assert first_status == "CREATE_COMPLETE", f"first stack now {first_status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
