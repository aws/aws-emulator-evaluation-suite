"""deploy-ipset-scope-change-set-previews-replacement."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-ipset-scope-change-set-previews-replacement"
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


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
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
    pages = cf.get_paginator("describe_stack_events").paginate(StackName=stack_id)
    return [e for page in pages for e in page["StackEvents"]][::-1]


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


# ---- Check-specific ----

_GONE = ("WAFNonexistentItemException",
         "AWS WAF couldn’t perform the operation because your resource doesn’t exist.")
_FIRST = "192.0.2.0/24"       # RFC 5737 TEST-NET-1
_SECOND = "198.51.100.0/24"   # RFC 5737 TEST-NET-2


def _body(set_name, scope, addresses):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Blocklist": {"Type": "AWS::WAFv2::IPSet", "Properties": {
            "Name": set_name, "Scope": scope, "IPAddressVersion": "IPV4",
            "Addresses": addresses, "Description": "sim2real scope preview set",
        }}},
        "Outputs": {
            "BlocklistRef": {"Value": {"Ref": "Blocklist"}},
            "BlocklistId": {"Value": {"Fn::GetAtt": ["Blocklist", "Id"]}},
        },
    })


def _prepared(cf, stack_id, label, template):
    """Create an UPDATE change set and return its ``Changes`` once it reaches CREATE_COMPLETE."""
    cs_id = cf.create_change_set(StackName=stack_id, ChangeSetName=label,
                                 ChangeSetType="UPDATE", TemplateBody=template)["Id"]
    deadline = time.monotonic() + 120
    while True:
        cs = cf.describe_change_set(ChangeSetName=cs_id)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"change set {label} still {cs['Status']!r}")
        time.sleep(2)
    assert (cs["Status"], cs["ExecutionStatus"]) == ("CREATE_COMPLETE", "AVAILABLE"), (
        f"change set {label} is {cs['Status']!r}/{cs['ExecutionStatus']!r}: "
        f"{cs.get('StatusReason')!r}"
    )
    return cs_id, cs["Changes"]


def _listed(wafv2, set_name):
    """``(Id, ARN)`` of every REGIONAL IP set named ``set_name``, across every page."""
    found, kw = [], {"Scope": "REGIONAL", "Limit": 100}
    while True:
        page = wafv2.list_ip_sets(**kw)
        found += [(s["Id"], s["ARN"]) for s in page["IPSets"] if s["Name"] == set_name]
        if not page.get("NextMarker") or not page["IPSets"]:
            return found
        kw["NextMarker"] = page["NextMarker"]


@tags("axis:happy-path", "cap:c2", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A change set moving an IPSet's create-only Scope plans a replacement; an Addresses edit
    plans an in-place modify, which executes on the same IP set WAFv2 lists under the same Id.

    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-wafv2-ipset.html
    """
    cf = ctx.client("cloudformation")
    wafv2 = ctx.client("wafv2")
    stack = ctx.unique_name("sim2real-xsvc-wafv2-scope-")
    set_name = ctx.unique_name("sim2real-xsvc-wafv2-scopeset-")

    stack_id = create_stack(ctx, cf, stack, _body(set_name, "REGIONAL", [_FIRST]))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    listed = _listed(wafv2, set_name)
    assert len(listed) == 1, f"WAFv2 lists {len(listed)} REGIONAL IP sets for the declared name"
    set_id = listed[0][0]
    ref = f"{set_name}|{set_id}|REGIONAL"
    assert (out["BlocklistRef"], out["BlocklistId"]) == (ref, set_id), (
        f"Ref/Id outputs {out!r} do not match the listed IP set"
    )

    _, scope_changes = _prepared(cf, stack_id, "sim2real-scope",
                                 _body(set_name, "CLOUDFRONT", [_FIRST]))
    got = [(c["Type"], c["ResourceChange"]["Action"], c["ResourceChange"]["LogicalResourceId"],
            c["ResourceChange"]["PhysicalResourceId"], c["ResourceChange"]["Replacement"],
            c["ResourceChange"]["Scope"], c["ResourceChange"]["Details"])
           for c in scope_changes]
    want = [("Resource", "Modify", "Blocklist", ref, "True", ["Properties"],
             [{"Target": {"Attribute": "Properties", "Name": "Scope",
                          "RequiresRecreation": "Always"},
               "Evaluation": "Static", "ChangeSource": "DirectModification"}])]
    assert got == want, f"Scope change set plans {got!r}, expected {want!r}"

    modify_id, addr_changes = _prepared(cf, stack_id, "sim2real-addresses",
                                        _body(set_name, "REGIONAL", [_FIRST, _SECOND]))
    got = [(c["ResourceChange"]["Action"], c["ResourceChange"]["Replacement"],
            [(d["Target"]["Name"], d["Target"]["RequiresRecreation"])
             for d in c["ResourceChange"]["Details"]])
           for c in addr_changes]
    want = [("Modify", "False", [("Addresses", "Never")])]
    assert got == want, f"Addresses change set plans {got!r}, expected {want!r}"

    cf.execute_change_set(ChangeSetName=modify_id)
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"in-place update ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    ip_set = wafv2.get_ip_set(Name=set_name, Scope="REGIONAL", Id=set_id)["IPSet"]
    got = (sorted(ip_set["Addresses"]), ip_set["Id"], _listed(wafv2, set_name),
           stack_outputs(cf, stack_id)["BlocklistRef"])
    want = (sorted([_FIRST, _SECOND]), set_id, listed, ref)
    assert got == want, f"after the in-place update WAFv2 reads {got!r}, expected {want!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: wafv2.get_ip_set(Name=set_name, Scope="REGIONAL", Id=set_id))
    expect_error(lambda: wafv2.get_ip_set(Name=set_name, Scope="REGIONAL", Id=set_id), *_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
