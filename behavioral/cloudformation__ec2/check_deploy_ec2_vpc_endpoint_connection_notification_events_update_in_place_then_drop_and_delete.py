"""deploy-ec2-vpc-endpoint-connection-notification-events-update-in-place-then-drop-and-delete."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-ec2-vpc-endpoint-connection-notification-events-update-in-place-then-drop-and-delete"
GROUP = "deploy"
SERVICES = ["cloudformation", "ec2"]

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


def expect_error(fn, code, message, undo=None, mask=None):
    """Assert ``fn()`` raises exactly ``(code, message)``, the id ``mask`` read as ``<id>``.

    On an unexpected success ``undo(result)`` registers the cleanup before the failure is raised.
    """
    try:
        result = fn()
    except ClientError as exc:
        text = exc.response["Error"].get("Message") or ""
        if mask:
            text = text.replace(mask, "<id>")
        got = (exc.response["Error"].get("Code"), text)
        assert got == (code, message), f"expected {(code, message)!r}, got {got!r}"
        return
    if undo is not None:
        undo(result)
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


# ---- Check-specific: the template, then run(). ----

_VPC_CIDR = "10.74.0.0/16"
_SUBNET_CIDR = "10.74.8.0/24"
_ID_SHAPES = {
    "vpce": re.compile(r"vpce-[0-9a-f]{17}"),
    "vpce-nfn": re.compile(r"vpce-nfn-[0-9a-f]{17}"),
}


def shaped(kind, value):
    """``value`` once it matches the ``kind`` id shape in ``_ID_SHAPES``; anything else fails."""
    assert isinstance(value, str) and _ID_SHAPES[kind].fullmatch(value), (
        f"{kind} id has an unexpected shape: {value!r}"
    )
    return value


def _template(service_name, zone, events, with_notification=True):
    """An interface endpoint in its own VPC, an SNS topic PrivateLink may publish to, and a
    connection notification on the endpoint for ``events`` unless ``with_notification`` is False."""
    resources = {
        "Topic": {"Type": "AWS::SNS::Topic"},
        "TopicAccess": {"Type": "AWS::SNS::TopicPolicy", "Properties": {
            "Topics": [{"Ref": "Topic"}],
            "PolicyDocument": {"Version": "2012-10-17", "Statement": [{
                "Effect": "Allow", "Principal": {"Service": "vpce.amazonaws.com"},
                "Action": "SNS:Publish", "Resource": {"Ref": "Topic"},
                "Condition": {"StringEquals": {"aws:SourceAccount": {"Ref": "AWS::AccountId"}}},
            }]},
        }},
        "Net": {"Type": "AWS::EC2::VPC", "Properties": {"CidrBlock": _VPC_CIDR}},
        "Lan": {"Type": "AWS::EC2::Subnet", "Properties": {
            "VpcId": {"Ref": "Net"}, "CidrBlock": _SUBNET_CIDR, "AvailabilityZone": zone}},
        "Guard": {"Type": "AWS::EC2::SecurityGroup", "Properties": {
            "GroupDescription": "sim2real interface endpoint group", "VpcId": {"Ref": "Net"}}},
        "Endpoint": {"Type": "AWS::EC2::VPCEndpoint", "Properties": {
            "VpcId": {"Ref": "Net"}, "ServiceName": service_name, "VpcEndpointType": "Interface",
            "PrivateDnsEnabled": False, "SubnetIds": [{"Ref": "Lan"}],
            "SecurityGroupIds": [{"Ref": "Guard"}]}},
    }
    outputs = {"TopicArn": {"Value": {"Ref": "Topic"}},
               "EndpointId": {"Value": {"Ref": "Endpoint"}}}
    if with_notification:
        resources["Notice"] = {
            "Type": "AWS::EC2::VPCEndpointConnectionNotification",
            "DependsOn": "TopicAccess",
            "Properties": {"VPCEndpointId": {"Ref": "Endpoint"},
                           "ConnectionNotificationArn": {"Ref": "Topic"},
                           "ConnectionEvents": list(events)},
        }
        outputs["NoticeRef"] = {"Value": {"Ref": "Notice"}}
        outputs["NoticeId"] = {
            "Value": {"Fn::GetAtt": ["Notice", "VPCEndpointConnectionNotificationId"]}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": outputs})


def _sts_interface_service(ec2, region):
    """The STS interface endpoint service the Region lists, and an available zone it serves."""
    services = paginate(ec2, "describe_vpc_endpoint_services", "ServiceDetails",
                        Filters=[{"Name": "service-type", "Values": ["Interface"]}])
    wanted = [s for s in services if s["Owner"] == "amazon"
              and s["ServiceName"].rsplit(".", 1)[-1] == "sts"
              and s["ServiceName"].startswith("com.amazonaws.")]
    assert len(wanted) == 1, f"expected one STS interface service, got {wanted!r}"
    up = {z["ZoneName"] for z in ec2.describe_availability_zones(
        Filters=[{"Name": "state", "Values": ["available"]}, {"Name": "region-name",
                                                             "Values": [region]}])[
        "AvailabilityZones"] if z.get("ZoneType", "availability-zone") == "availability-zone"}
    zones = sorted(set(wanted[0]["AvailabilityZones"]) & up)
    assert zones, f"no available zone serves {wanted[0]['ServiceName']!r}"
    return wanted[0]["ServiceName"], zones[0]


def _listed(ec2, notification_id):
    """The rows of the full paginated notification listing that carry ``notification_id``."""
    rows = paginate(ec2, "describe_vpc_endpoint_connection_notifications",
                    "ConnectionNotificationSet")
    return [r for r in rows if r["ConnectionNotificationId"] == notification_id]


def _expected(notification_id, endpoint_id, topic_arn, events, region):
    return {"ServiceRegion": region, "ConnectionNotificationId": notification_id, "VpcEndpointId": endpoint_id,
            "ConnectionNotificationType": "Topic", "ConnectionNotificationArn": topic_arn,
            "ConnectionEvents": sorted(events), "ConnectionNotificationState": "Enabled"}


def _normalised(row):
    return {**row, "ConnectionEvents": sorted(row.get("ConnectionEvents", []))}


@tags("axis:happy-path", "cap:c3", "cap:c4", "concern:deploy", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A CloudFormation VPC endpoint connection notification reads back through EC2 on its endpoint.

    Its events update in place on the same id, dropping it leaves the endpoint without it, and
    deleting the stack removes the endpoint.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-cfnvecn-")
    service_name, zone = _sts_interface_service(ec2, ctx.region)

    stack_id = create_stack(ctx, cf, stack, _template(service_name, zone, ["Connect"]))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    endpoint_id = shaped("vpce", out["EndpointId"])
    notice_id = shaped("vpce-nfn", out["NoticeRef"])
    topic_arn = out["TopicArn"]
    topic_shape = (rf"arn:aws[a-z-]*:sns:{re.escape(ctx.region)}:{re.escape(ctx.account)}"
                   r":[\w-]{1,256}")
    assert re.fullmatch(topic_shape, topic_arn), f"topic ARN has an unexpected shape: {topic_arn!r}"
    physical = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Notice")[
        "StackResourceDetail"]["PhysicalResourceId"]
    assert (physical, out["NoticeId"]) == (notice_id, notice_id), (
        f"physical id {physical!r} and GetAtt id {out['NoticeId']!r} differ from Ref {notice_id!r}"
    )

    rows = until(lambda: _listed(ec2, notice_id), bool)
    want = _expected(notice_id, endpoint_id, topic_arn, ["Connect"], ctx.region)
    assert [_normalised(r) for r in rows] == [want], f"EC2 lists {rows!r}, expected {want!r}"
    by_endpoint = ec2.describe_vpc_endpoint_connection_notifications(
        Filters=[{"Name": "vpc-endpoint-id", "Values": [endpoint_id]}])["ConnectionNotificationSet"]
    assert [r["ConnectionNotificationId"] for r in by_endpoint] == [notice_id], (
        f"the endpoint filter lists {by_endpoint!r}"
    )

    # ConnectionEvents update without interruption: the same notification carries both events.
    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(service_name, zone, ["Connect", "Delete"]))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"events update ended {status!r}"
    want = _expected(notice_id, endpoint_id, topic_arn, ["Connect", "Delete"], ctx.region)
    rows = until(lambda: [_normalised(r) for r in _listed(ec2, notice_id)],
                 lambda got: got == [want])
    assert rows == [want], f"after the events update EC2 lists {rows!r}, expected {want!r}"
    assert stack_outputs(cf, stack_id)["NoticeRef"] == notice_id, "the update replaced the notice"

    # Dropping only the notification removes it while its endpoint still answers.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(
        service_name, zone, ["Connect", "Delete"], with_notification=False))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"notification-dropping update ended {status!r}"
    left = until(lambda: _listed(ec2, notice_id), lambda got: got == [])
    assert left == [], f"the dropped notification is still listed: {left!r}"
    endpoints = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"]
    assert [e["VpcEndpointId"] for e in endpoints] == [endpoint_id], (
        f"the endpoint no longer answers after the notification drop: {endpoints!r}"
    )

    delete_stack(cf, stack_id)
    until_raises(lambda: ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id]))
    gone_endpoint = ("InvalidVpcEndpointId.NotFound", "The Vpc Endpoint Id '<id>' does not exist")
    expect_error(lambda: ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id]), *gone_endpoint,
                 mask=endpoint_id)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
