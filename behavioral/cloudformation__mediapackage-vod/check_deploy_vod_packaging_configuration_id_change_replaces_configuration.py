"""deploy-vod-packaging-configuration-id-change-replaces-configuration."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-vod-packaging-configuration-id-change-replaces-configuration"
GROUP = "deploy"
SERVICES = ["cloudformation", "mediapackage-vod"]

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


def is_subsequence(want, rows):
    """True when ``want`` occurs in ``rows`` in order (gaps allowed)."""
    it = iter(rows)
    return all(w in it for w in want)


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

_MANIFEST = "main"


def _template(group_id, config_id):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Group": {"Type": "AWS::MediaPackage::PackagingGroup",
                      "Properties": {"Id": group_id}},
            "Config": {"Type": "AWS::MediaPackage::PackagingConfiguration", "Properties": {
                "Id": config_id,
                "PackagingGroupId": {"Ref": "Group"},
                "HlsPackage": {"HlsManifests": [{"ManifestName": _MANIFEST}],
                               "SegmentDurationSeconds": 4},
                "Tags": [{"Key": "config-role", "Value": "hls-egress"}],
            }},
        },
        "Outputs": {
            "ConfigRef": {"Value": {"Ref": "Config"}},
            "ConfigArn": {"Value": {"Fn::GetAtt": ["Config", "Arn"]}},
        },
    })


def _physical_ids(cf, stack_id):
    rows = paginate(cf, "list_stack_resources", "StackResourceSummaries", StackName=stack_id)
    return {r["LogicalResourceId"]: r["PhysicalResourceId"] for r in rows}


def _configs_in(vod, group_id):
    return sorted(c["Id"] for c in paginate(vod, "list_packaging_configurations",
                                            "PackagingConfigurations",
                                            PackagingGroupId=group_id))


def _change_set(cf, stack_id, template, name):
    """An UPDATE change set for ``template``, created and described until CREATE_COMPLETE."""
    cs_id = cf.create_change_set(StackName=stack_id, ChangeSetName=name,
                                 ChangeSetType="UPDATE", TemplateBody=template)["Id"]
    described = until(lambda: cf.describe_change_set(ChangeSetName=cs_id),
                      lambda d: d["Status"] in ("CREATE_COMPLETE", "FAILED"))
    assert described["Status"] == "CREATE_COMPLETE", (
        f"change set ended {described['Status']!r}: {described.get('StatusReason')!r}"
    )
    return cs_id, described


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A new Id on a stack's VOD packaging configuration replaces it instead of updating it.

    The change set replaces only the configuration; afterwards the group holds just the new Id
    with the template's packaging and tags, and the old Id answers NotFoundException.
    """
    cf = ctx.client("cloudformation")
    vod = ctx.client("mediapackage-vod")
    name = ctx.unique_name("sim2real-xsvc-vodcfgid-")
    group_id = f"{name}-grp"
    first_id = f"{name}-one"
    second_id = f"{name}-two"

    stack_id = create_stack(ctx, cf, name, _template(group_id, first_id))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    partition = stack_id.split(":")[1]
    prefix = f"arn:{partition}:mediapackage-vod:{ctx.region}:{ctx.account}"
    out = stack_outputs(cf, stack_id)
    first_arn = f"{prefix}:packaging-configurations/{first_id}"
    assert (out["ConfigRef"], out["ConfigArn"]) == (first_id, first_arn), f"outputs {out!r}"
    listed = until(lambda: _configs_in(vod, group_id), bool)
    assert listed == [first_id], f"ListPackagingConfigurations for the group: {listed!r}"
    before = vod.describe_packaging_configuration(Id=first_id)
    assert (before["Arn"], before["PackagingGroupId"]) == (first_arn, group_id), (
        f"DescribePackagingConfiguration {before['Arn']!r} in {before['PackagingGroupId']!r}"
    )

    cs_id, described = _change_set(cf, stack_id, _template(group_id, second_id),
                                   "sim2real-config-id")
    changes = [c["ResourceChange"] for c in described["Changes"]]
    summary = [(c["LogicalResourceId"], c["Action"], c.get("Replacement")) for c in changes]
    assert summary == [("Config", "Modify", "True")], f"change set changes {summary!r}"
    details = [(d["Target"]["Attribute"], d["Target"].get("Name"),
                d["Target"].get("RequiresRecreation")) for d in changes[0]["Details"]]
    assert details == [("Properties", "Id", "Always")], f"change details {details!r}"
    assert changes[0]["PhysicalResourceId"] == first_id, (
        f"change set names physical id {changes[0]['PhysicalResourceId']!r}"
    )

    cf.execute_change_set(ChangeSetName=cs_id)
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", (
        f"update ended {status!r}: {decisive_rows(stack_events(cf, stack_id), 'Config')!r}"
    )
    second_arn = f"{prefix}:packaging-configurations/{second_id}"
    out = stack_outputs(cf, stack_id)
    assert (out["ConfigRef"], out["ConfigArn"]) == (second_id, second_arn), f"outputs {out!r}"
    physical = _physical_ids(cf, stack_id)
    assert physical == {"Group": group_id, "Config": second_id}, f"physical ids {physical!r}"

    # The group keeps exactly one configuration: the new one, and the old Id is gone from it.
    listed = until(lambda: _configs_in(vod, group_id), lambda ids: ids == [second_id])
    assert listed == [second_id], f"ListPackagingConfigurations after replacement: {listed!r}"
    after = vod.describe_packaging_configuration(Id=second_id)
    got = (after["Arn"], after["PackagingGroupId"],
           [m.get("ManifestName") for m in after["HlsPackage"]["HlsManifests"]],
           after["HlsPackage"].get("SegmentDurationSeconds"),
           {k: v for k, v in after.get("Tags", {}).items() if k != "sim2real"})
    want = (second_arn, group_id, [_MANIFEST], 4, {"config-role": "hls-egress"})
    assert got == want, f"replacement configuration reads {got!r}, expected {want!r}"
    until_raises(lambda: vod.describe_packaging_configuration(Id=first_id))
    missing = ("NotFoundException", f"PackagingConfig with id={first_id} not found")
    expect_error(lambda: vod.describe_packaging_configuration(Id=first_id), *missing)
    rows = decisive_rows(stack_events(cf, stack_id), "Config")
    assert is_subsequence([("Config", "CREATE_COMPLETE"), ("Config", "UPDATE_COMPLETE"),
                           ("Config", "DELETE_COMPLETE")], rows), f"Config events {rows!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: vod.describe_packaging_group(Id=group_id))
    missing = ("NotFoundException", f"PackagingConfig with id={second_id} not found")
    expect_error(lambda: vod.describe_packaging_configuration(Id=second_id), *missing)
    missing = ("NotFoundException", f"PackagingGroup with id={group_id} not found")
    expect_error(lambda: vod.describe_packaging_group(Id=group_id), *missing)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
