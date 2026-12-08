"""deploy-ec2-vpc-endpoint-connection-notification-unknown-event-rejected."""
from __future__ import annotations

import json
import re
import time


from behavioral_harness import tags

CHECK = "deploy-ec2-vpc-endpoint-connection-notification-unknown-event-rejected"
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


def validation_rows(cf, stack_id):
    """Sorted ``(logical id, ValidationName, Status, FailureMode, Reason, Path)`` rows."""
    # ``describe_events`` is CloudFormation's DescribeEvents operation: its OperationEvents carry the
    # early-validation results, which DescribeStackEvents does not.
    return sorted(
        (e.get("LogicalResourceId"), e.get("ValidationName"), e.get("ValidationStatus"),
         e.get("ValidationFailureMode"), e.get("ValidationStatusReason"), e.get("ValidationPath"))
        for e in paginate(cf, "describe_events", "OperationEvents", StackName=stack_id)
        if e.get("EventType") == "VALIDATION_ERROR"
    )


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

_VPC_CIDR = "10.76.0.0/16"
_SUBNET_CIDR = "10.76.4.0/24"
_UNKNOWN_EVENT = "Approve"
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
_REJECTED = (
    "Invalid connection event (Service: Ec2, Status Code: 400, Request ID: <id>) "
    "(SDK Attempt Count: <n>)",
    "InvalidRequest",
)


def _template(service_name, zone, events=None):
    """An interface endpoint with a topic PrivateLink may publish to; with ``events``, a
    connection notification on the endpoint for exactly those events."""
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
            "GroupDescription": "sim2real endpoint notification group", "VpcId": {"Ref": "Net"}}},
        "Endpoint": {"Type": "AWS::EC2::VPCEndpoint", "Properties": {
            "VpcId": {"Ref": "Net"}, "ServiceName": service_name, "VpcEndpointType": "Interface",
            "PrivateDnsEnabled": False, "SubnetIds": [{"Ref": "Lan"}],
            "SecurityGroupIds": [{"Ref": "Guard"}]}},
    }
    if events is not None:
        resources["Notice"] = {
            "Type": "AWS::EC2::VPCEndpointConnectionNotification", "DependsOn": "TopicAccess",
            "Properties": {"VPCEndpointId": {"Ref": "Endpoint"},
                           "ConnectionNotificationArn": {"Ref": "Topic"},
                           "ConnectionEvents": list(events)}}
    return json.dumps({"AWSTemplateFormatVersion": "2010-09-09", "Resources": resources,
                       "Outputs": {"EndpointId": {"Value": {"Ref": "Endpoint"}}}})


def _interface_service_and_zone(ec2, region):
    """The Region's own STS interface endpoint service, as listed, and a live zone serving it."""
    listed = paginate(ec2, "describe_vpc_endpoint_services", "ServiceDetails",
                      Filters=[{"Name": "service-type", "Values": ["Interface"]}])
    sts = [d for d in listed if d["Owner"] == "amazon" and d["ServiceName"].startswith(
        "com.amazonaws.") and d["ServiceName"].split(".")[-1] == "sts"]
    assert len(sts) == 1, f"the Region lists {len(sts)} STS interface services: {sts!r}"
    live = {z["ZoneName"] for z in ec2.describe_availability_zones(Filters=[
        {"Name": "state", "Values": ["available"]},
        {"Name": "region-name", "Values": [region]},
        {"Name": "zone-type", "Values": ["availability-zone"]}])["AvailabilityZones"]}
    served = sorted(live.intersection(sts[0]["AvailabilityZones"]))
    assert served, f"no live zone serves {sts[0]['ServiceName']!r}"
    return sts[0]["ServiceName"], served[0]


def _on_endpoint(ec2, endpoint_id):
    """(id, sorted events) of each notification EC2 lists on the endpoint, every page read."""
    rows = paginate(ec2, "describe_vpc_endpoint_connection_notifications",
                    "ConnectionNotificationSet",
                    Filters=[{"Name": "vpc-endpoint-id", "Values": [endpoint_id]}])
    return [(r["ConnectionNotificationId"], sorted(r.get("ConnectionEvents", []))) for r in rows]


@tags("axis:rejection", "cap:c3", "cap:c4", "concern:deploy", "concern:negative-classes",
      "plane:control")
def run(ctx) -> None:
    """EC2 refuses a CloudFormation endpoint connection notification for an unknown event.

    The update rolls back leaving the endpoint without a notification, and the same notification
    for the Connect event then deploys and is listed on the endpoint.
    """
    cf = ctx.client("cloudformation")
    ec2 = ctx.client("ec2")
    stack = ctx.unique_name("sim2real-cfnvecnneg-")
    service_name, zone = _interface_service_and_zone(ec2, ctx.region)

    stack_id = create_stack(ctx, cf, stack, _template(service_name, zone))
    status = wait_stack(cf, stack_id, timeout_s=600.0)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    endpoint_id = shaped("vpce", stack_outputs(cf, stack_id)["EndpointId"])
    before = _on_endpoint(ec2, endpoint_id)
    assert before == [], f"a fresh endpoint already lists notifications: {before!r}"

    cf.update_stack(StackName=stack_id,
                    TemplateBody=_template(service_name, zone, [_UNKNOWN_EVENT]))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_ROLLBACK_COMPLETE", f"unknown-event update ended {status!r}"
    rows = validation_rows(cf, stack_id)
    assert rows == [], f"refused by early validation, not by EC2: {rows!r}"
    reason = failed_reason(stack_events(cf, stack_id), "Notice")
    got = handler_reason(reason, ctx.account, stack, endpoint_id)
    assert got == _REJECTED, f"handler reason {got!r}, expected {_REJECTED!r}"
    left = _on_endpoint(ec2, endpoint_id)
    assert left == [], f"the refused notification is listed on the endpoint: {left!r}"

    # The identical notification for a documented event is accepted on the same endpoint.
    cf.update_stack(StackName=stack_id, TemplateBody=_template(service_name, zone, ["Connect"]))
    status = wait_stack(cf, stack_id)
    assert status == "UPDATE_COMPLETE", f"Connect-event update ended {status!r}"
    notice = cf.describe_stack_resource(StackName=stack_id, LogicalResourceId="Notice")[
        "StackResourceDetail"]["PhysicalResourceId"]
    shaped("vpce-nfn", notice)
    listed = until(lambda: _on_endpoint(ec2, endpoint_id), bool)
    assert listed == [(notice, ["Connect"])], f"the endpoint lists {listed!r} for {notice!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
