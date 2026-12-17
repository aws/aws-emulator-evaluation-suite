"""deploy-ipset-name-change-replaces-ipset."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-ipset-name-change-replaces-ipset"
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

_MISSING = ("WAFNonexistentItemException",
            "AWS WAF couldn’t perform the operation because your resource doesn’t exist.")
_CIDRS = ["198.51.100.0/24", "203.0.113.16/28"]


def _ipset_template(set_name, description):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Blocklist": {"Type": "AWS::WAFv2::IPSet", "Properties": {
            "Name": set_name,
            "Scope": "REGIONAL",
            "IPAddressVersion": "IPV4",
            "Addresses": _CIDRS,
            "Description": description,
        }}},
        "Outputs": {
            "SetRef": {"Value": {"Ref": "Blocklist"}},
            "SetId": {"Value": {"Fn::GetAtt": ["Blocklist", "Id"]}},
            "SetArn": {"Value": {"Fn::GetAtt": ["Blocklist", "Arn"]}},
        },
    })


def _listed_ipsets(wafv2, prefix):
    """(name, id) of every REGIONAL IP set whose name starts with ``prefix``, across all pages."""
    found, marker = [], None
    while True:
        kw = {"Scope": "REGIONAL", "Limit": 100}
        if marker:
            kw["NextMarker"] = marker
        page = wafv2.list_ip_sets(**kw)
        found += [(s["Name"], s["Id"]) for s in page.get("IPSets", [])
                  if s["Name"].startswith(prefix)]
        marker = page.get("NextMarker")
        if not marker or not page.get("IPSets"):
            return sorted(found)


def _update_via_change_set(cf, stack_id, template, label):
    """Create an UPDATE change set, return its Changes once ready, then execute and wait."""
    cs_id = cf.create_change_set(StackName=stack_id, ChangeSetName=label,
                                 ChangeSetType="UPDATE", TemplateBody=template)["Id"]
    deadline = time.monotonic() + 120
    while True:
        cs = cf.describe_change_set(ChangeSetName=cs_id)
        if cs["Status"] in ("CREATE_COMPLETE", "FAILED"):
            break
        assert time.monotonic() < deadline, f"change set still {cs['Status']!r}"
        time.sleep(2)
    assert cs["Status"] == "CREATE_COMPLETE", f"change set ended {cs['Status']!r}"
    changes = [c["ResourceChange"] for c in cs["Changes"]]
    cf.execute_change_set(ChangeSetName=cs_id)
    return changes, wait_stack(cf, stack_id)


def _summary(changes):
    """(logical id, action, replacement, sorted (property, recreation) pairs) per change."""
    return [(c["LogicalResourceId"], c["Action"], c.get("Replacement"),
             sorted((d["Target"].get("Name"), d["Target"].get("RequiresRecreation"))
                    for d in c.get("Details", []) if d["Target"].get("Attribute") == "Properties"))
            for c in changes]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Renaming a CloudFormation IPSet replaces it: a new Id and ARN, the old set gone from WAFv2.

    A Description change updates the same IP set in place, as the contrast.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-wafv2-ipset.html
    """
    cf = ctx.client("cloudformation")
    wafv2 = ctx.client("wafv2")
    family = ctx.unique_name("sim2real-xsvc-ipsetrn-")
    stack, first, second = f"{family}-stack", f"{family}-a", f"{family}-b"

    stack_id = create_stack(ctx, cf, stack, _ipset_template(first, "first revision"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    before = stack_outputs(cf, stack_id)
    assert before["SetRef"] == f"{first}|{before['SetId']}|REGIONAL", (
        f"Ref {before['SetRef']!r} is not name|id|scope for Id {before['SetId']!r}"
    )

    # In-place contrast: Description is updatable, so the Id survives and the text changes.
    changes, status = _update_via_change_set(
        cf, stack_id, _ipset_template(first, "second revision"), "describe-only")
    assert status == "UPDATE_COMPLETE", f"description update ended {status!r}"
    assert _summary(changes) == [("Blocklist", "Modify", "False", [("Description", "Never")])], (
        f"description change set {_summary(changes)!r}"
    )
    kept = wafv2.get_ip_set(Name=first, Scope="REGIONAL", Id=before["SetId"])["IPSet"]
    assert (kept["ARN"], kept["Description"]) == (before["SetArn"], "second revision"), (
        f"after the description update the set reads {(kept['ARN'], kept['Description'])!r}"
    )

    # Name is create-only: the change set plans a replacement and the stack swaps the set.
    changes, status = _update_via_change_set(
        cf, stack_id, _ipset_template(second, "second revision"), "rename")
    assert status == "UPDATE_COMPLETE", (
        f"rename ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    assert _summary(changes) == [("Blocklist", "Modify", "True", [("Name", "Always")])], (
        f"rename change set {_summary(changes)!r}"
    )
    after = stack_outputs(cf, stack_id)
    assert after["SetId"] != before["SetId"], f"the rename kept Id {after['SetId']!r}"
    assert after["SetRef"] == f"{second}|{after['SetId']}|REGIONAL", f"Ref {after['SetRef']!r}"

    listed = until(lambda: _listed_ipsets(wafv2, family),
                   lambda got: got == [(second, after["SetId"])])
    assert listed == [(second, after["SetId"])], f"ListIPSets {listed!r}"
    fresh = wafv2.get_ip_set(Name=second, Scope="REGIONAL", Id=after["SetId"])["IPSet"]
    got = (fresh["ARN"], fresh["Name"], sorted(fresh["Addresses"]), fresh["IPAddressVersion"])
    assert got == (after["SetArn"], second, sorted(_CIDRS), "IPV4"), f"new IP set reads {got!r}"
    expect_error(lambda: wafv2.get_ip_set(Name=first, Scope="REGIONAL", Id=before["SetId"]),
                 *_MISSING)

    delete_stack(cf, stack_id)
    expect_error(lambda: wafv2.get_ip_set(Name=second, Scope="REGIONAL", Id=after["SetId"]),
                 *_MISSING)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
