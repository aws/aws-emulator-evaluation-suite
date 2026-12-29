"""deploy-route53profiles-profile-name-change-replaces-profile."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-route53profiles-profile-name-change-replaces-profile"
GROUP = "deploy"
SERVICES = ["cloudformation", "route53profiles"]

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

def _missing(profile_id):
    return ("ResourceNotFoundException",
            f'[RSLVR-05007] Can\'t find the resource with ID "{profile_id}".')


def _one_profile(name, label):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Dns": {"Type": "AWS::Route53Profiles::Profile", "Properties": {
            "Name": name,
            "Tags": [{"Key": "sim2real-label", "Value": label}],
        }}},
        "Outputs": {
            "Id": {"Value": {"Ref": "Dns"}},
            "Arn": {"Value": {"Fn::GetAtt": ["Dns", "Arn"]}},
        },
    })


def _planned_update(cf, stack_id, body):
    """Create an UPDATE change set and wait until it is computed; return its id and changes."""
    cs_id = cf.create_change_set(StackName=stack_id, ChangeSetName="sim2real-rename",
                                 ChangeSetType="UPDATE", TemplateBody=body)["Id"]
    computed = until(lambda: cf.describe_change_set(ChangeSetName=cs_id),
                     lambda d: d["Status"] in ("CREATE_COMPLETE", "FAILED"), 120.0)
    assert computed["Status"] == "CREATE_COMPLETE", (
        f"change set ended {computed['Status']!r}: {computed.get('StatusReason')!r}"
    )
    rows = []
    for change in computed["Changes"]:
        rc = change["ResourceChange"]
        targets = sorted((d["Target"]["Attribute"], d["Target"].get("Name"),
                          d["Target"].get("RequiresRecreation")) for d in rc.get("Details", []))
        rows.append((rc["LogicalResourceId"], rc["Action"], rc.get("Replacement"), targets))
    return cs_id, sorted(rows)


def _by_name(r53p, name):
    return sorted((p["Id"], p["Arn"]) for p in paginate(r53p, "list_profiles", "ProfileSummaries")
                  if p["Name"] == name)


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Renaming a CloudFormation Route 53 profile replaces it: a new profile id has the new name.

    The change set plans a replacement, the old id answers ResourceNotFoundException afterwards,
    and only the new profile is listed under the new name.
    """
    cf = ctx.client("cloudformation")
    r53p = ctx.client("route53profiles")
    stack = ctx.unique_name("sim2real-cfnr53p-rename-")
    first_name = ctx.unique_name("sim2real-r53p-first-")
    second_name = ctx.unique_name("sim2real-r53p-second-")

    stack_id = create_stack(ctx, cf, stack, _one_profile(first_name, "kept"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    before = stack_outputs(cf, stack_id)
    old_id = before["Id"]
    assert old_id.startswith("rp-"), f"Ref is not a profile id: {old_id!r}"
    listed = until(lambda: _by_name(r53p, first_name), bool)
    assert listed == [(old_id, before["Arn"])], f"ListProfiles under the first name: {listed!r}"

    cs_id, plan = _planned_update(cf, stack_id, _one_profile(second_name, "kept"))
    assert plan == [("Dns", "Modify", "True", [("Properties", "Name", "Always")])], (
        f"the rename plans {plan!r}"
    )
    cf.execute_change_set(ChangeSetName=cs_id)
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"rename ended {status!r}: {decisive_rows(stack_events(cf, stack_id), 'Dns')!r}"
    )
    after = stack_outputs(cf, stack_id)
    new_id = after["Id"]
    assert new_id.startswith("rp-") and new_id != old_id, (
        f"Ref after the rename {new_id!r}, before {old_id!r}"
    )

    # The replacement is a new profile with the new name and the same template tag.
    profile = r53p.get_profile(ProfileId=new_id)["Profile"]
    view = {k: profile.get(k) for k in ("Id", "Name", "Arn", "Status", "OwnerId")}
    assert view == {"Id": new_id, "Name": second_name, "Arn": after["Arn"], "Status": "COMPLETE",
                    "OwnerId": ctx.account}, f"GetProfile of the replacement reads {view!r}"
    assert after["Arn"] != before["Arn"] and after["Arn"].endswith(f":profile/{new_id}"), (
        f"GetAtt Arn after {after['Arn']!r}, before {before['Arn']!r}"
    )
    labels = until(lambda: r53p.list_tags_for_resource(ResourceArn=after["Arn"])["Tags"],
                   lambda t: "sim2real-label" in t)
    assert {k: v for k, v in labels.items() if k.startswith("sim2real")} == {
        "sim2real": stack, "sim2real-label": "kept"}, f"replacement tags {labels!r}"

    # The profile under the old id is gone, and the listing holds only the replacement.
    until_raises(lambda: r53p.get_profile(ProfileId=old_id))
    expect_error(lambda: r53p.get_profile(ProfileId=old_id), *_missing(old_id))
    gone = until(lambda: _by_name(r53p, first_name), lambda r: r == [])
    assert gone == [], f"ListProfiles still shows the first name: {gone!r}"
    renamed = _by_name(r53p, second_name)
    assert renamed == [(new_id, after["Arn"])], f"ListProfiles under the new name: {renamed!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: r53p.get_profile(ProfileId=new_id))
    expect_error(lambda: r53p.get_profile(ProfileId=new_id), *_missing(new_id))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
