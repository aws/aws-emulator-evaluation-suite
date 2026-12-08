"""deploy-lightsail-instance-round-trip-and-delete."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-lightsail-instance-round-trip-and-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "lightsail"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per-stack delete deadline, seconds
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


def _bounded(ctx, timeout_s):
    """timeout_s, cut to the time the runner has left less 10 s, so the wait fails first."""
    left = ctx.time_left()
    return timeout_s if left is None else max(1.0, min(timeout_s, left - 10.0))


def until_raises(ctx, fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    timeout_s = _bounded(ctx, timeout_s)
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(ctx, fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    timeout_s = _bounded(ctx, timeout_s)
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

_BLUEPRINT = "amazon_linux_2023"
# A documentation range: the instance admits SSH from nowhere real, and no other port is opened.
_SSH_SOURCE = "198.51.100.0/24"


def _smallest_linux_bundle(lightsail):
    """The cheapest active Linux bundle with a public IPv4 address, ties broken by id."""
    bundles = [b for b in paginate(lightsail, "get_bundles", "bundles")
               if b.get("isActive") and "LINUX_UNIX" in b.get("supportedPlatforms", [])
               and b.get("publicIpv4AddressCount", 0) >= 1]
    assert bundles, "GetBundles lists no active Linux bundle with a public IPv4 address"
    return min(bundles, key=lambda b: (b["price"], b["bundleId"]))


def _stack_template(instance, key_pair, bundle_id, label):
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Key": {"Type": "AWS::Lightsail::KeyPair", "Properties": {"KeyPairName": key_pair}},
            "Box": {"Type": "AWS::Lightsail::Instance", "Properties": {
                "InstanceName": instance,
                "BlueprintId": _BLUEPRINT,
                "BundleId": bundle_id,
                "KeyPairName": {"Ref": "Key"},
                "Networking": {"Ports": [{
                    "FromPort": 22, "ToPort": 22, "Protocol": "tcp", "Cidrs": [_SSH_SOURCE],
                }]},
                "Tags": [{"Key": "sim2real-box", "Value": label}],
            }},
        },
        "Outputs": {
            "BoxRef": {"Value": {"Ref": "Box"}},
            "BoxArn": {"Value": {"Fn::GetAtt": ["Box", "InstanceArn"]}},
            "BoxZone": {"Value": {"Fn::GetAtt": ["Box", "Location.AvailabilityZone"]}},
            "BoxKey": {"Value": {"Fn::GetAtt": ["Box", "SshKeyName"]}},
        },
    })


def _named(lightsail, name):
    """Every instance Lightsail lists (all pages) under ``name``."""
    return [i for i in paginate(lightsail, "get_instances", "instances") if i["name"] == name]


def _open_ports(lightsail, name):
    rows = lightsail.get_instance_port_states(instanceName=name)["portStates"]
    return sorted((p["fromPort"], p["toPort"], p["protocol"], p["state"],
                   sorted(p.get("cidrs", [])), sorted(p.get("ipv6Cidrs", [])))
                  for p in rows)


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A CloudFormation Lightsail instance reads back through Lightsail, then is gone with its stack.

    Ref, ARN, zone, CPU count, key pair, bundle, blueprint, ports and tags match Lightsail's own reads.
    Reference: https://docs.aws.amazon.com/AWSCloudFormation/latest/TemplateReference/aws-resource-lightsail-instance.html
    """
    cf = ctx.client("cloudformation")
    lightsail = ctx.client("lightsail")
    stack = ctx.unique_name("sim2real-cfnls-box-")
    instance = ctx.unique_name("sim2real-cfnls-box-i-")
    key_pair = ctx.unique_name("sim2real-cfnls-box-k-")
    label = ctx.unique_name("box-")

    blueprints = {b["blueprintId"]: b for b in paginate(lightsail, "get_blueprints", "blueprints")}
    assert blueprints.get(_BLUEPRINT, {}).get("isActive") is True, (
        f"blueprint {_BLUEPRINT!r} not listed active: {blueprints.get(_BLUEPRINT)!r}"
    )
    bundle = _smallest_linux_bundle(lightsail)

    stack_id = create_stack(ctx, cf, stack,
                            _stack_template(instance, key_pair, bundle["bundleId"], label))
    status = wait_stack(cf, stack_id, timeout_s=900.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    partition = stack_id.split(":")[1]

    # Ref against an independent, paginated list, then the instance's own read.
    listed = until(ctx, lambda: _named(lightsail, instance), bool)
    assert [i["name"] for i in listed] == [out["BoxRef"]] == [instance], (
        f"GetInstances lists {[i['name'] for i in listed]!r} for Ref {out['BoxRef']!r}"
    )
    box = until(ctx, lambda: lightsail.get_instance(instanceName=instance)["instance"],
                lambda b: b["state"]["name"] == "running", timeout_s=300.0)
    arn_prefix = f"arn:{partition}:lightsail:{ctx.region}:{ctx.account}:Instance/"
    assert box["arn"] == out["BoxArn"] == listed[0]["arn"], (
        f"instance arn {box['arn']!r}, GetAtt {out['BoxArn']!r}, listed {listed[0]['arn']!r}"
    )
    assert box["arn"].startswith(arn_prefix) and len(box["arn"]) > len(arn_prefix), (
        f"instance arn of shape {box['arn'][:len(arn_prefix)]!r}..., expected {arn_prefix!r}<id>"
    )
    got = (box["blueprintId"], box["bundleId"], box["resourceType"], box["location"]["regionName"],
           box["sshKeyName"], box["hardware"]["cpuCount"])
    want = (_BLUEPRINT, bundle["bundleId"], "Instance", ctx.region, key_pair, bundle["cpuCount"])
    assert got == want, f"(blueprint, bundle, type, region, key, cpus) {got!r}, expected {want!r}"
    assert (out["BoxZone"], out["BoxKey"]) == (box["location"]["availabilityZone"], key_pair), (
        f"GetAtt zone and key {out['BoxZone']!r}, {out['BoxKey']!r}; instance {box['location']!r}"
    )
    assert box["location"]["availabilityZone"].startswith(ctx.region), (
        f"zone {box['location']['availabilityZone']!r} outside {ctx.region!r}"
    )

    # The templated port list replaces the defaults: only SSH, only from the templated range.
    ports = until(ctx, lambda: _open_ports(lightsail, instance),
                  lambda p: p == [(22, 22, "tcp", "open", [_SSH_SOURCE], [])])
    assert ports == [(22, 22, "tcp", "open", [_SSH_SOURCE], [])], f"port states {ports!r}"
    box_tags = {t["key"]: t.get("value") for t in box.get("tags", [])}
    assert box_tags == {"sim2real": stack, "sim2real-box": label}, f"instance tags {box_tags!r}"
    key = lightsail.get_key_pair(keyPairName=key_pair)["keyPair"]
    assert key["name"] == key_pair, f"key pair read {key['name']!r}, expected {key_pair!r}"

    delete_stack(cf, stack_id)
    gone = ("NotFoundException", f"The Instance does not exist: {instance}")
    until_raises(ctx, lambda: lightsail.get_instance(instanceName=instance), timeout_s=300.0)
    expect_error(lambda: lightsail.get_instance(instanceName=instance), *gone)
    expect_error(lambda: lightsail.stop_instance(instanceName=instance), *gone)
    assert _named(lightsail, instance) == [], "the deleted instance is still listed"
    expect_error(lambda: lightsail.get_key_pair(keyPairName=key_pair),
                 "NotFoundException", f"The KeyPair does not exist: {key_pair}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
