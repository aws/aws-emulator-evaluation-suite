"""deploy-core-network-prefix-list-association-round-trip-and-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-core-network-prefix-list-association-round-trip-and-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "networkmanager"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack: one deadline for the wait-out, the delete and its wait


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

_ALIAS = "branchOffices"
_CIDR = "10.42.0.0/16"
_GONE = ("ResourceNotFoundException", "Resource not found.")


def _policy(region):
    """A one-segment core network policy with a single edge in ``region``."""
    return {
        "version": "2021.12",
        "core-network-configuration": {
            "asn-ranges": ["64512-64520"],
            "edge-locations": [{"location": region}],
        },
        "segments": [{"name": "branch", "require-attachment-acceptance": False}],
    }


def _template(prefix_list_name, region, with_association=True):
    """A prefix list and a core network with a live policy, optionally associated by ``_ALIAS``."""
    resources = {
        "Offices": {"Type": "AWS::EC2::PrefixList", "Properties": {
            "PrefixListName": prefix_list_name,
            "AddressFamily": "IPv4",
            "MaxEntries": 2,
            "Entries": [{"Cidr": _CIDR, "Description": "branch office range"}],
        }},
        "Global": {"Type": "AWS::NetworkManager::GlobalNetwork", "Properties": {
            "Description": "sim2real prefix list association global network",
        }},
        "Core": {"Type": "AWS::NetworkManager::CoreNetwork", "Properties": {
            "GlobalNetworkId": {"Ref": "Global"},
            "Description": "sim2real prefix list association core network",
            "PolicyDocument": _policy(region),
        }},
    }
    outputs = {
        "CoreNetworkId": {"Value": {"Fn::GetAtt": ["Core", "CoreNetworkId"]}},
        "CoreNetworkArn": {"Value": {"Fn::GetAtt": ["Core", "CoreNetworkArn"]}},
        "PrefixListId": {"Value": {"Ref": "Offices"}},
        "PrefixListArn": {"Value": {"Fn::GetAtt": ["Offices", "Arn"]}},
    }
    if with_association:
        resources["Association"] = {
            "Type": "AWS::NetworkManager::CoreNetworkPrefixListAssociation",
            "Properties": {
                "CoreNetworkId": {"Fn::GetAtt": ["Core", "CoreNetworkId"]},
                "PrefixListArn": {"Fn::GetAtt": ["Offices", "Arn"]},
                "PrefixListAlias": _ALIAS,
            },
        }
        outputs["AssociationRef"] = {"Value": {"Ref": "Association"}}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": outputs,
    })


def _associations(nm, core_network_id):
    return paginate(nm, "list_core_network_prefix_list_associations", "PrefixListAssociations",
                    CoreNetworkId=core_network_id)


def _settled(nm, core_network_id):
    """The association list, read once the core network has left UPDATING."""
    def read():
        state = nm.get_core_network(CoreNetworkId=core_network_id)["CoreNetwork"]["State"]
        return state, _associations(nm, core_network_id)
    return until(read, lambda r: r[0] == "AVAILABLE", timeout_s=600.0)[1]


@tags("axis:happy-path", "cap:c1", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A core network prefix list association from a stack reads back through Network Manager.

    Dropping it in an update leaves the core network with no association, and deleting the stack
    leaves the core network's associations unreadable.
    """
    cf = ctx.client("cloudformation")
    nm = ctx.client("networkmanager")
    stack = ctx.unique_name("sim2real-cfnnm-plassoc-")
    prefix_list_name = ctx.unique_name("sim2real-cfnnm-plassoc-pl-")

    stack_id = create_stack(ctx, cf, stack, _template(prefix_list_name, ctx.region))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]
    cn_id = out["CoreNetworkId"]
    assert re.fullmatch(r"core-network-[0-9a-f]{8,17}", cn_id), (
        f"core network id shape: {cn_id!r}"
    )
    assert re.fullmatch(r"pl-[0-9a-f]{17}", out["PrefixListId"]), (
        f"prefix list Ref shape: {out['PrefixListId']!r}"
    )
    pl_arn = f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:prefix-list/{out['PrefixListId']}"
    assert out["PrefixListArn"] == pl_arn, f"prefix list Arn {out['PrefixListArn']!r} != {pl_arn!r}"

    # The core network is the stack's own: it is listed under the stack's global network.
    listed_cn = [c for c in paginate(nm, "list_core_networks", "CoreNetworks")
                 if c["CoreNetworkId"] == cn_id]
    assert [c["CoreNetworkArn"] for c in listed_cn] == [out["CoreNetworkArn"]], (
        f"ListCoreNetworks rows for the stack's core network: {listed_cn!r}"
    )

    assocs = _settled(nm, cn_id)
    want = [{"CoreNetworkId": cn_id, "PrefixListArn": pl_arn, "PrefixListAlias": _ALIAS}]
    assert assocs == want, f"associations {assocs!r}, expected {want!r}"
    assert out["AssociationRef"] == f"{cn_id}|{pl_arn}", (
        f"association Ref {out['AssociationRef']!r}, core network {cn_id!r}, prefix list {pl_arn!r}"
    )
    by_arn = paginate(nm, "list_core_network_prefix_list_associations", "PrefixListAssociations",
                      CoreNetworkId=cn_id, PrefixListArn=pl_arn)
    assert by_arn == want, f"associations filtered by prefix list {by_arn!r}, expected {want!r}"

    # Child before parent: an update dropping only the association removes it from the same
    # core network, and the association can no longer be deleted directly.
    dropped = _template(prefix_list_name, ctx.region, with_association=False)
    cf.update_stack(StackName=stack_id, TemplateBody=dropped)
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", (
        f"association-removing update ended {status!r}: "
        f"{decisive_rows(stack_events(cf, stack_id))!r}"
    )
    assert stack_outputs(cf, stack_id)["CoreNetworkId"] == cn_id, "core network was replaced"
    after = _settled(nm, cn_id)
    assert after == [], f"after dropping the association the core network lists {after!r}"
    expect_error(
        lambda: nm.delete_core_network_prefix_list_association(
            CoreNetworkId=cn_id, PrefixListArn=pl_arn),
        *_GONE,
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: _associations(nm, cn_id), timeout_s=600.0)
    expect_error(lambda: _associations(nm, cn_id), *_GONE)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
