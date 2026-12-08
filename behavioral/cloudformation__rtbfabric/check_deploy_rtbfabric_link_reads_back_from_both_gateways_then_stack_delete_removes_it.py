"""deploy-rtbfabric-link-reads-back-from-both-gateways-then-stack-delete-removes-it."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-rtbfabric-link-reads-back-from-both-gateways-then-stack-delete-removes-it"
GROUP = "deploy"
SERVICES = ["cloudformation", "rtbfabric"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})


_DELETE_BUDGET_S = 2400.0  # per-stack delete deadline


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


# ---- Check-specific: the template, then run(). ----

_LOG_SAMPLING = {"ErrorLog": 12.5, "FilterLog": 4.0}
_LINK_TAG = ("rtb-link-role", "bidstream-a")


def _base_template(domain):
    """A VPC with one subnet and security group holding one requester and one responder gateway."""
    net = {"VpcId": {"Ref": "Vpc"}, "SubnetIds": [{"Ref": "Subnet"}],
           "SecurityGroupIds": [{"Fn::GetAtt": ["Group", "GroupId"]}]}
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {
            "Vpc": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": "10.73.0.0/16"}},
            "Subnet": {"Type": "AWS::EC2::Subnet", "Properties": {
                "VpcId": {"Ref": "Vpc"}, "CidrBlock": "10.73.8.0/24",
                "AvailabilityZone": {"Fn::Select": [0, {"Fn::GetAZs": ""}]},
            }},
            "Group": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
                "VpcId": {"Ref": "Vpc"}, "GroupDescription": "rtb fabric link gateways",
            }},
            "Requester": {"Type": "AWS::RTBFabric::RequesterGateway", "Properties": dict(net)},
            "Responder": {"Type": "AWS::RTBFabric::ResponderGateway", "Properties": {
                **net, "Port": 443, "Protocol": "HTTPS", "DomainName": domain,
            }},
        },
        "Outputs": {
            "RequesterId": {"Value": {"Fn::GetAtt": ["Requester", "GatewayId"]}},
            "ResponderId": {"Value": {"Fn::GetAtt": ["Responder", "GatewayId"]}},
        },
    })


def _link_template(requester, responder):
    """One AWS::RTBFabric::Link from ``requester`` to ``responder`` with log sampling and a tag."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Link": {"Type": "AWS::RTBFabric::Link", "Properties": {
            "GatewayId": requester,
            "PeerGatewayId": responder,
            "LinkLogSettings": {"ApplicationLogs": {"LinkApplicationLogSampling": _LOG_SAMPLING}},
            "Tags": [{"Key": _LINK_TAG[0], "Value": _LINK_TAG[1]}],
        }}},
        "Outputs": {
            "LinkRef": {"Value": {"Ref": "Link"}},
            "LinkArn": {"Value": {"Fn::GetAtt": ["Link", "Arn"]}},
            "LinkId": {"Value": {"Fn::GetAtt": ["Link", "LinkId"]}},
            "LinkDirection": {"Value": {"Fn::GetAtt": ["Link", "LinkDirection"]}},
        },
    })


def _link_or_none(rtb, gateway, link_id):
    """GetLink on ``gateway``'s side, or None while that side answers ResourceNotFoundException."""
    try:
        return rtb.get_link(gatewayId=gateway, linkId=link_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _backoff_until(fn, done, timeout_s):
    """Poll ``fn()`` from 2 s backing off to 20 s until ``done(result)``; return the result."""
    deadline, delay = time.monotonic() + timeout_s, 2.0
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 20.0)


def _refusal(fn):
    """``(Code, Message)`` of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal but the call succeeded: {result!r}")


@tags("axis:happy-path", "cap:c3", "concern:deploy", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A CloudFormation RTB Fabric link is the link both gateways read, with its Ref, Arn and settings.

    Deleting its stack removes the link from the requester's and the responder's side.
    """
    cf = ctx.client("cloudformation")
    rtb = ctx.client("rtbfabric")
    base = ctx.unique_name("sim2real-cfnrtb-gw-")
    base_id = create_stack(ctx, cf, base, _base_template(f"{base}.example.com"))
    status = wait_stack(cf, base_id, timeout_s=1500.0)
    assert status == "CREATE_COMPLETE", (
        f"gateway stack ended {status!r}: {decisive_rows(stack_events(cf, base_id))!r}"
    )
    gateways = stack_outputs(cf, base_id)
    requester, responder = gateways["RequesterId"], gateways["ResponderId"]

    name = ctx.unique_name("sim2real-cfnrtb-link-")
    link_stack = create_stack(ctx, cf, name, _link_template(requester, responder))
    status = wait_stack(cf, link_stack, timeout_s=900.0)
    assert status == "CREATE_COMPLETE", (
        f"link stack ended {status!r}: {decisive_rows(stack_events(cf, link_stack))!r}"
    )
    out = stack_outputs(cf, link_stack)
    link_id = out["LinkId"]
    partition = link_stack.split(":")[1]
    arn = f"arn:{partition}:rtbfabric:{ctx.region}:{ctx.account}:gateway/{requester}/link/{link_id}"
    assert (out["LinkArn"], out["LinkRef"]) == (arn, arn), (
        f"GetAtt Arn {out['LinkArn']!r} and Ref {out['LinkRef']!r}, expected both {arn!r}"
    )
    physical = cf.describe_stack_resource(StackName=link_stack, LogicalResourceId="Link")
    assert physical["StackResourceDetail"]["PhysicalResourceId"] == arn, (
        f"physical id {physical['StackResourceDetail']['PhysicalResourceId']!r}, expected {arn!r}"
    )

    # The link id against an independent, paginated listing of the requester gateway's links.
    listed = until(
        lambda: [x for x in paginate(rtb, "list_links", "links", gatewayId=requester)
                 if x["linkId"] == link_id],
        bool,
    )
    assert [(x["gatewayId"], x["peerGatewayId"]) for x in listed] == [(requester, responder)], (
        f"ListLinks on the requester lists the link as {listed!r}"
    )

    mine = rtb.get_link(gatewayId=requester, linkId=link_id)
    got = {k: mine.get(k) for k in ("gatewayId", "peerGatewayId", "linkId", "direction")}
    want = {"gatewayId": requester, "peerGatewayId": responder, "linkId": link_id,
            "direction": out["LinkDirection"]}
    assert got == want, f"GetLink on the requester reads {got!r}, expected {want!r}"
    sampling = mine.get("logSettings", {}).get("applicationLogs", {}).get("sampling")
    assert sampling == {"errorLog": 12.5, "filterLog": 4.0}, f"log sampling reads {sampling!r}"
    assert mine["status"] == "REQUESTED", f"the deployed link is {mine['status']!r}"
    tags_read = rtb.list_tags_for_resource(resourceArn=arn).get("tags")
    want_tags = {_LINK_TAG[0]: _LINK_TAG[1], "sim2real": name,
                 "aws:cloudformation:stack-name": name, "aws:cloudformation:stack-id": link_stack,
                 "aws:cloudformation:logical-id": "Link"}
    assert tags_read == want_tags, (
        f"tags on the link's Arn read {tags_read!r}"
    )

    # The responder's side of the same link: the peer gateway sees the request from the requester.
    theirs = _backoff_until(lambda: _link_or_none(rtb, responder, link_id), bool, 300.0)
    got = {k: theirs.get(k) for k in ("gatewayId", "peerGatewayId", "linkId", "status")}
    want = {"gatewayId": responder, "peerGatewayId": requester, "linkId": link_id,
            "status": "REQUESTED"}
    assert got == want, f"GetLink on the responder reads {got!r}, expected {want!r}"

    delete_stack(cf, link_stack)
    for side in (requester, responder):
        gone = _backoff_until(lambda s=side: _link_or_none(rtb, s, link_id), lambda r: r is None,
                              900.0)
        assert gone is None, f"the link still reads on gateway side {side!r}: {gone!r}"
    refused = _refusal(lambda: rtb.get_link(gatewayId=requester, linkId=link_id))
    assert refused == ("ResourceNotFoundException", "The link has been deleted and cannot be modified."), (
        f"GetLink after the stack delete answered {refused!r}"
    )
    left = [x["linkId"] for x in paginate(rtb, "list_links", "links", gatewayId=requester)]
    assert link_id not in left, f"ListLinks on the requester still lists the link: {left!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
