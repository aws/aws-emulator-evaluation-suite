"""deploy-iotwireless-device-profile-round-trip-tag-update-then-stack-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-iotwireless-device-profile-round-trip-tag-update-then-stack-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "iotwireless"]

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


def _gone(profile_id):
    return ("ResourceNotFoundException",
            "Cannot complete the step because resource is not found, "
            f"with resource type DeviceProfile, resource Id {profile_id}")

_LORAWAN = {
    "MacVersion": "1.0.3",
    "RegParamsRevision": "RP002-1.0.1",
    "RfRegion": "US915",
    "MaxEirp": 13,
    "SupportsJoin": True,
    "SupportsClassB": False,
    "SupportsClassC": False,
    "Supports32BitFCnt": True,
}


def _template(profile, tier):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Profile": {"Type": "AWS::IoTWireless::DeviceProfile", "Properties": {
            "Name": profile,
            "LoRaWAN": _LORAWAN,
            "Tags": [{"Key": "fleet-tier", "Value": tier}],
        }}},
        "Outputs": {
            "ProfileRef": {"Value": {"Ref": "Profile"}},
            "ProfileArn": {"Value": {"Fn::GetAtt": ["Profile", "Arn"]}},
            "ProfileId": {"Value": {"Fn::GetAtt": ["Profile", "Id"]}},
        },
    })


def _every_page(call, key):
    """All ``key`` rows across NextToken pages; iotwireless list calls have no boto paginator."""
    rows, token = [], None
    for _ in range(50):
        page = call(**({"NextToken": token} if token else {}), MaxResults=100)
        rows.extend(page[key])
        token = page.get("NextToken")
        if not token:
            return rows
    raise AssertionError(f"{key} still paging after 50 pages")


def _listed(iotw, profile_id):
    return [p for p in _every_page(iotw.list_device_profiles, "DeviceProfileList")
            if p.get("Id") == profile_id]


def _own_tags(iotw, arn):
    got = iotw.list_tags_for_resource(ResourceArn=arn)["Tags"]
    return {t["Key"]: t["Value"] for t in got if not t["Key"].startswith("aws:")}


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A stack's LoRaWAN device profile reads back through iotwireless with its templated settings.

    A tag-only update lands on the same profile id, and deleting the stack removes the profile from
    the read and the list.
    """
    cf = ctx.client("cloudformation")
    iotw = ctx.client("iotwireless")
    stack = ctx.unique_name("sim2real-cfniotw-dp-")
    profile = ctx.unique_name("sim2real-cfniotw-p-")

    stack_id = create_stack(ctx, cf, stack, _template(profile, "bronze"))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    profile_id = out["ProfileRef"]
    arn = f"arn:{partition}:iotwireless:{ctx.region}:{ctx.account}:DeviceProfile/{profile_id}"
    assert out["ProfileId"] == profile_id, (
        f"GetAtt Id {out['ProfileId']!r} differs from Ref {profile_id!r}"
    )

    listed = until(lambda: _listed(iotw, profile_id), bool)
    assert [(p.get("Name"), p.get("Arn")) for p in listed] == [(profile, arn)], (
        f"ListDeviceProfiles rows {listed!r}"
    )
    got = iotw.get_device_profile(Id=profile_id)
    ident = {k: got.get(k) for k in ("Id", "Name", "Arn")}
    assert ident == {"Id": profile_id, "Name": profile, "Arn": arn}, f"identity {ident!r}"
    assert out["ProfileArn"] == arn, f"GetAtt Arn {out['ProfileArn']!r}, expected {arn!r}"
    lorawan = got.get("LoRaWAN", {})
    settings = {k: lorawan.get(k) for k in _LORAWAN}
    assert settings == _LORAWAN, f"LoRaWAN settings {settings!r}, expected {_LORAWAN!r}"
    seen = _own_tags(iotw, arn)
    assert seen == {"sim2real": stack, "fleet-tier": "bronze"}, f"tags {seen!r}"

    # Tags are the one in-place property: the update keeps the id, and the new value lands.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(profile, "silver"))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"tag update ended {status!r}"
    out_after = stack_outputs(cf, stack_id)
    assert out_after["ProfileRef"] == profile_id, (
        f"tag update replaced the profile: Ref {out_after['ProfileRef']!r}"
    )
    seen = until(lambda: _own_tags(iotw, arn), lambda t: t.get("fleet-tier") == "silver")
    assert seen == {"sim2real": stack, "fleet-tier": "silver"}, f"tags after update {seen!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: iotw.get_device_profile(Id=profile_id))
    expect_error(lambda: iotw.get_device_profile(Id=profile_id), *_gone(profile_id))
    remaining = until(lambda: _listed(iotw, profile_id), lambda rows: rows == [])
    assert remaining == [], f"ListDeviceProfiles still lists the deleted profile: {remaining!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
