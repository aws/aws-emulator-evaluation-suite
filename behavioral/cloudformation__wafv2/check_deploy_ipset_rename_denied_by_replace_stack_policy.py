"""deploy-ipset-rename-denied-by-replace-stack-policy."""
from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "deploy-ipset-rename-denied-by-replace-stack-policy"
GROUP = "deploy"
SERVICES = ["cloudformation", "wafv2"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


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
    pages = cf.get_paginator("describe_stack_events").paginate(StackName=stack_id)
    return [e for page in pages for e in page["StackEvents"]][::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


# ---- Check-specific ----

_FIRST = "192.0.2.0/24"       # RFC 5737 TEST-NET-1
_SECOND = "198.51.100.0/24"   # RFC 5737 TEST-NET-2

# Replacing the IP set is denied; every other update action is allowed.
_POLICY = {"Statement": [
    {"Effect": "Deny", "Action": "Update:Replace", "Principal": "*",
     "Resource": "LogicalResourceId/Allowlist"},
    {"Effect": "Allow", "Action": "Update:*", "Principal": "*", "Resource": "*"},
]}
# A one-update override that lets the IP set be replaced.
_OVERRIDE = {"Statement": [
    {"Effect": "Allow", "Action": "Update:*", "Principal": "*", "Resource": "*"},
]}


def _body(set_name, addresses):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Allowlist": {"Type": "AWS::WAFv2::IPSet", "Properties": {
            "Name": set_name, "Scope": "REGIONAL", "IPAddressVersion": "IPV4",
            "Addresses": addresses, "Description": "sim2real replace-guarded set",
        }}},
        "Outputs": {"AllowlistRef": {"Value": {"Ref": "Allowlist"}}},
    })


def _read(wafv2, set_name):
    """``[(Id, sorted Addresses)]`` of every REGIONAL IP set named ``set_name``, across pages."""
    found, kw = [], {"Scope": "REGIONAL", "Limit": 100}
    while True:
        page = wafv2.list_ip_sets(**kw)
        found += [s["Id"] for s in page["IPSets"] if s["Name"] == set_name]
        if not page.get("NextMarker") or not page["IPSets"]:
            break
        kw["NextMarker"] = page["NextMarker"]
    return [(i, sorted(wafv2.get_ip_set(Name=set_name, Scope="REGIONAL",
                                        Id=i)["IPSet"]["Addresses"])) for i in found]


def _update(cf, stack_id, template, **kw):
    """UpdateStack, wait for a terminal status; return it with the Allowlist rows it added."""
    seen = len(stack_events(cf, stack_id))
    cf.update_stack(StackName=stack_id, TemplateBody=template, **kw)
    status = wait_stack(cf, stack_id)
    return status, decisive_rows(stack_events(cf, stack_id)[seen:], "Allowlist")


@tags("axis:rejection", "cap:c2", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A stack policy denying Update:Replace refuses an IPSet Name change, which needs replacement,
    and rolls back with WAFv2 unchanged; an in-place edit passes, and the same rename passes under
    a one-update override policy that leaves the stack policy as set.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/UserGuide/protect-stack-resources.html
    """
    cf = ctx.client("cloudformation")
    wafv2 = ctx.client("wafv2")
    stack = ctx.unique_name("sim2real-xsvc-wafv2-guard-")
    first_name = ctx.unique_name("sim2real-xsvc-wafv2-guardset-")
    renamed = ctx.unique_name("sim2real-xsvc-wafv2-renamed-")

    stack_id = create_stack(ctx, cf, stack, _body(first_name, [_FIRST]),
                            StackPolicyBody=json.dumps(_POLICY))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    before = _read(wafv2, first_name)
    assert len(before) == 1 and before[0][1] == [_FIRST], f"WAFv2 reads {before!r}"
    set_id = before[0][0]
    ref = f"{first_name}|{set_id}|REGIONAL"
    assert stack_outputs(cf, stack_id) == {"AllowlistRef": ref}, (
        f"outputs {stack_outputs(cf, stack_id)!r}, expected the listed IP set's Ref"
    )

    # The rename needs a replacement, which the policy denies: the update rolls back.
    status, rows = _update(cf, stack_id, _body(renamed, [_FIRST]))
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"denied rename ended {status!r} with IPSet rows {rows!r}"
    )
    # The denied update fails the resource, and the rollback restores it in place.
    want_rows = [("Allowlist", "UPDATE_FAILED"), ("Allowlist", "UPDATE_COMPLETE")]
    assert rows == want_rows, f"denied rename left IPSet rows {rows!r}, expected {want_rows!r}"
    got = (_read(wafv2, first_name), _read(wafv2, renamed), stack_outputs(cf, stack_id))
    assert got == (before, [], {"AllowlistRef": ref}), (
        f"after the denied rename WAFv2 (old name, new name) and the stack read {got!r}, "
        f"expected the original set alone and its Ref"
    )

    # Update:Modify is allowed: the same physical IP set takes the new address list.
    both = sorted([_FIRST, _SECOND])
    status, rows = _update(cf, stack_id, _body(first_name, [_FIRST, _SECOND]))
    assert status == "UPDATE_COMPLETE", f"in-place update ended {status!r}: {rows!r}"
    got = _read(wafv2, first_name)
    assert got == [(set_id, both)], (
        f"after the in-place update WAFv2 reads {len(got)} set(s) {[a for _, a in got]!r}, "
        f"expected the original Id with {both!r}"
    )

    # An override policy for this update admits the replacement the stack policy denies.
    status, rows = _update(cf, stack_id, _body(renamed, [_FIRST, _SECOND]),
                           StackPolicyDuringUpdateBody=json.dumps(_OVERRIDE))
    assert status == "UPDATE_COMPLETE", f"overridden rename ended {status!r}: {rows!r}"
    old, new = _read(wafv2, first_name), _read(wafv2, renamed)
    assert old == [] and len(new) == 1 and new[0][1] == both and new[0][0] != set_id, (
        f"after the overridden rename WAFv2 reads {len(old)} set(s) under the old name and "
        f"{[(i == set_id, a) for i, a in new]!r} (same Id?, addresses) under the new one, "
        f"expected only a new set with {both!r}"
    )
    want = {"AllowlistRef": f"{renamed}|{new[0][0]}|REGIONAL"}
    assert stack_outputs(cf, stack_id) == want, (
        f"outputs {stack_outputs(cf, stack_id)!r}, expected the replacement set's Ref"
    )
    policy = json.loads(cf.get_stack_policy(StackName=stack_id)["StackPolicyBody"])
    assert policy == _POLICY, f"stack policy after the override reads {policy!r}, expected {_POLICY!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
