"""deploy-core-network-prefix-list-association-without-live-policy-rejected."""
from __future__ import annotations

import json
import re
import time

from behavioral_harness import tags

CHECK = "deploy-core-network-prefix-list-association-without-live-policy-rejected"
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
_HANDLER_REASON = re.compile(
    r'^Resource handler returned message: "(?P<message>.*)" '
    r"\(RequestToken: [0-9a-f-]+, HandlerErrorCode: (?P<code>[A-Za-z]+)\)$",
    re.DOTALL,
)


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


def failed_reason(events, logical_id, status="CREATE_FAILED"):
    """The reason on the single ``status`` row of ``logical_id``: never an *_IN_PROGRESS row."""
    rows = [e.get("ResourceStatusReason") for e in events
            if e["LogicalResourceId"] == logical_id and e["ResourceStatus"] == status]
    assert len(rows) == 1, f"expected one {status} row for {logical_id}, got {rows!r}"
    return rows[0]


def masked(text, account, *names):
    """``text`` masking only Request ID, RequestToken, SDK Attempt Count, account, run names."""
    text = re.sub(r"((?:Extended )?Request ID): [^,;)]+", r"\1: <id>", text)
    text = re.sub(r"RequestToken: [0-9a-f-]+", "RequestToken: <token>", text)
    text = re.sub(r"SDK Attempt Count: \d+", "SDK Attempt Count: <n>", text)
    text = text.replace(account, "<account>")
    for name in sorted(names, key=len, reverse=True):
        text = text.replace(name, "<name>")
    return text


def handler_reason(reason, account, *names):
    """``(masked message, HandlerErrorCode)`` of a registry-handler reason; compare with ==."""
    m = _HANDLER_REASON.match(reason or "")
    assert m is not None, f"not a resource-handler failure reason: {reason!r}"
    return masked(m["message"], account, *names), m["code"]


# ---- Check-specific: the template, then run(). ----

_ALIAS = "datacenterRanges"
_REFUSED = (
    "A live policy was not found "
    "(Service: NetworkManager, Status Code: 400, Request ID: <id>) (SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _core_policy(region):
    """Two segments on one edge in ``region``: enough for the core network to hold a live policy."""
    return {
        "version": "2021.12",
        "core-network-configuration": {
            "asn-ranges": ["64600-64610"],
            "edge-locations": [{"location": region}],
        },
        "segments": [{"name": "prod"}, {"name": "dev"}],
    }


def _stack_body(list_name, policy=None, associate=False):
    """A managed prefix list beside a core network; ``policy`` and the association are optional."""
    core = {"GlobalNetworkId": {"Ref": "Net"}, "Description": "sim2real live policy gate"}
    if policy is not None:
        core["PolicyDocument"] = policy
    resources = {
        "Ranges": {"Type": "AWS::EC2::PrefixList", "Properties": {
            "PrefixListName": list_name, "AddressFamily": "IPv4", "MaxEntries": 3,
            "Entries": [{"Cidr": "172.20.0.0/20", "Description": "datacenter"}],
        }},
        "Net": {"Type": "AWS::NetworkManager::GlobalNetwork", "Properties": {
            "Description": "sim2real live policy gate",
        }},
        "CoreNet": {"Type": "AWS::NetworkManager::CoreNetwork", "Properties": core},
    }
    if associate:
        resources["RangesLink"] = {
            "Type": "AWS::NetworkManager::CoreNetworkPrefixListAssociation",
            "Properties": {
                "CoreNetworkId": {"Fn::GetAtt": ["CoreNet", "CoreNetworkId"]},
                "PrefixListArn": {"Fn::GetAtt": ["Ranges", "Arn"]},
                "PrefixListAlias": _ALIAS,
            },
        }
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": resources,
        "Outputs": {
            "CoreId": {"Value": {"Fn::GetAtt": ["CoreNet", "CoreNetworkId"]}},
            "RangesArn": {"Value": {"Fn::GetAtt": ["Ranges", "Arn"]}},
        },
    })


def _links_once_available(nm, core_id):
    """The core network's prefix list associations, read after it stops UPDATING."""
    def read():
        core = nm.get_core_network(CoreNetworkId=core_id)["CoreNetwork"]
        rows = paginate(nm, "list_core_network_prefix_list_associations",
                        "PrefixListAssociations", CoreNetworkId=core_id)
        return core["State"], rows
    return until(read, lambda r: r[0] == "AVAILABLE", timeout_s=600.0)[1]


@tags("axis:rejection", "cap:c1", "concern:deploy", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A prefix list association on a core network with no live policy fails and rolls back.

    The core network keeps no association; once the same update also gives it a policy, it deploys.
    """
    cf = ctx.client("cloudformation")
    nm = ctx.client("networkmanager")
    stack = ctx.unique_name("sim2real-cfnnm-plgate-")
    list_name = ctx.unique_name("sim2real-cfnnm-plgate-pl-")

    stack_id = create_stack(ctx, cf, stack, _stack_body(list_name))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"policy-less stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    core_id, ranges_arn = out["CoreId"], out["RangesArn"]
    assert re.fullmatch(r"core-network-[0-9a-f]{8,17}", core_id), (
        f"core network id shape: {core_id!r}"
    )
    arn_shape = (rf"arn:{re.escape(stack_id.split(':')[1])}:ec2:{re.escape(ctx.region)}:"
                 rf"{re.escape(ctx.account)}:prefix-list/pl-[0-9a-f]{{17}}")
    assert re.fullmatch(arn_shape, ranges_arn), f"prefix list Arn {ranges_arn!r} !~ {arn_shape!r}"
    assert _links_once_available(nm, core_id) == [], "a new core network already has associations"

    # Break exactly one thing: the association is added while the core network has no policy.
    cf.update_stack(StackName=stack_id, TemplateBody=_stack_body(list_name, associate=True))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "UPDATE_ROLLBACK_COMPLETE", (
        f"association without a live policy ended {status!r}: "
        f"{decisive_rows(stack_events(cf, stack_id))!r}"
    )
    reason = failed_reason(stack_events(cf, stack_id), "RangesLink")
    got = handler_reason(reason, ctx.account, stack, list_name)
    assert got == _REFUSED, f"handler reason {got!r}, expected {_REFUSED!r}"
    assert stack_outputs(cf, stack_id)["CoreId"] == core_id, "rollback replaced the core network"
    links = _links_once_available(nm, core_id)
    assert links == [], f"the refused association is listed: {links!r}"

    # Restore: the same association, with the core network given a policy in the same update.
    cf.update_stack(StackName=stack_id, TemplateBody=_stack_body(
        list_name, policy=_core_policy(ctx.region), associate=True))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "UPDATE_COMPLETE", (
        f"association with a live policy ended {status!r}: "
        f"{decisive_rows(stack_events(cf, stack_id))!r}"
    )
    links = _links_once_available(nm, core_id)
    want = [{"CoreNetworkId": core_id, "PrefixListArn": ranges_arn, "PrefixListAlias": _ALIAS}]
    assert links == want, f"associations {links!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
