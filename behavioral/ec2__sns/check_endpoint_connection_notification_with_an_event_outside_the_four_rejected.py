"""endpoint-connection-notification-with-an-event-outside-the-four-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "endpoint-connection-notification-with-an-event-outside-the-four-rejected"
GROUP = "endpoint-notifications"
SERVICES = ["ec2", "sns"]

_EVENTS = ["Accept", "Connect", "Delete", "Reject"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until(read, *, budget_s: float, what: str):
    """Poll ``read()`` until it returns something truthy, raising after ``budget_s``."""
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        value = read()
        if value:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s")
        time.sleep(delay)
        delay = min(delay * 1.5, 10.0)


def _error(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` raises; an unexpected success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _endpoint_state(ec2, endpoint_id: str) -> str:
    found = ec2.describe_vpc_endpoints(
        Filters=[{"Name": "vpc-endpoint-id", "Values": [endpoint_id]}]
    )["VpcEndpoints"]
    return found[0]["State"].lower() if found else "deleted"


def _delete_endpoint(ec2, endpoint_id: str) -> None:
    ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id])
    _until(lambda: _endpoint_state(ec2, endpoint_id) == "deleted", budget_s=300,
           what="the interface endpoint's deletion")


def _delete_subnet(ec2, subnet_id: str) -> None:
    """Delete the subnet, waiting out the endpoint's network interfaces as they detach."""
    delay = 2.0
    for attempt in range(10):
        try:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 30.0)


def _notifications_for(ec2, endpoint_id: str) -> list:
    pages = ec2.get_paginator("describe_vpc_endpoint_connection_notifications").paginate(
        Filters=[{"Name": "vpc-endpoint-id", "Values": [endpoint_id]}]
    )
    return [n for page in pages for n in page["ConnectionNotificationSet"]]


def _sts_service(ec2, region: str) -> dict:
    """The Region's STS interface endpoint service, as the service catalogue lists it."""
    pages = ec2.get_paginator("describe_vpc_endpoint_services").paginate(
        Filters=[{"Name": "service-type", "Values": ["Interface"]}]
    )
    for page in pages:
        for svc in page["ServiceDetails"]:
            if svc["ServiceName"].endswith(f"{region}.sts") and svc["Owner"] == "amazon":
                return svc
    raise AssertionError(f"no Amazon-owned STS interface endpoint service is listed in {region}")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A connection notification on an interface endpoint naming an event other than Connect,
    Accept, Reject or Delete is refused and not created; the four events to the same topic are.

    Reference: https://docs.aws.amazon.com/vpc/latest/privatelink/manage-notifications-endpoint.html
    """
    ec2 = ctx.client("ec2")
    sns = ctx.client("sns")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    topic_name = ctx.unique_name("sim2real-xsvc-vpcen-")
    topic_arn = sns.create_topic(Name=topic_name, Tags=tag)["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    assert re.fullmatch(
        rf"arn:[^:]+:sns:{re.escape(ctx.region)}:{ctx.account}:{re.escape(topic_name)}", topic_arn
    ), f"topic ARN {topic_arn!r} is not arn:<partition>:sns:<region>:<account>:<topic name>"
    sns.set_topic_attributes(
        TopicArn=topic_arn,
        AttributeName="Policy",
        AttributeValue=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "vpce.amazonaws.com"},
                "Action": "SNS:Publish",
                "Resource": topic_arn,
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }],
        }),
    )

    service = _sts_service(ec2, ctx.region)
    zone = sorted(service["AvailabilityZones"])[0]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.64.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": tag}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"VPC id {vpc_id!r} is not vpc-<hex>"
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.64.1.0/24", AvailabilityZone=zone,
        TagSpecifications=[{"ResourceType": "subnet", "Tags": tag}],
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: _delete_subnet(ec2, subnet_id),
                             "InvalidSubnetID.NotFound"))
    assert re.fullmatch(r"subnet-[0-9a-f]{8,17}", subnet_id), (
        f"subnet id {subnet_id!r} is not subnet-<hex>"
    )

    endpoint_id = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface",
        VpcId=vpc_id,
        ServiceName=service["ServiceName"],
        SubnetIds=[subnet_id],
        PrivateDnsEnabled=False,
        TagSpecifications=[{"ResourceType": "vpc-endpoint", "Tags": tag}],
    )["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(_teardown(lambda e=endpoint_id: _delete_endpoint(ec2, e),
                             "InvalidVpcEndpointId.NotFound"))
    assert re.fullmatch(r"vpce-[0-9a-f]{8,17}", endpoint_id), (
        f"endpoint id {endpoint_id!r} is not vpce-<hex>"
    )
    _until(lambda: _endpoint_state(ec2, endpoint_id) == "available", budget_s=600,
           what="the interface endpoint becoming available")

    got = _error(lambda: ec2.create_vpc_endpoint_connection_notification(
        VpcEndpointId=endpoint_id, ConnectionNotificationArn=topic_arn,
        ConnectionEvents=["Accept", "Modify"],
    ))
    assert got == ("InvalidParameter", "Invalid connection event"), (
        f"an event list naming 'Modify' gave {got!r}"
    )

    created = ec2.create_vpc_endpoint_connection_notification(
        VpcEndpointId=endpoint_id, ConnectionNotificationArn=topic_arn, ConnectionEvents=_EVENTS,
    )["ConnectionNotification"]
    notification_id = created["ConnectionNotificationId"]
    ctx.on_cleanup(_teardown(
        lambda n=notification_id: ec2.delete_vpc_endpoint_connection_notifications(
            ConnectionNotificationIds=[n]),
        "InvalidConnectionNotification",
    ))
    assert re.fullmatch(r"vpce-nfn-[0-9a-f]{8,17}", notification_id), (
        f"notification id {notification_id!r} is not vpce-nfn-<hex>"
    )

    listed = _until(lambda: _notifications_for(ec2, endpoint_id), budget_s=60,
                    what="the accepted notification being listed")
    assert [n["ConnectionNotificationId"] for n in listed] == [notification_id], (
        f"the endpoint lists notifications {[n['ConnectionNotificationId'] for n in listed]!r}; "
        "only the accepted one should exist"
    )
    only = listed[0]
    assert sorted(only["ConnectionEvents"]) == _EVENTS, (
        f"the accepted notification holds events {only['ConnectionEvents']!r}"
    )
    assert only["ConnectionNotificationArn"] == topic_arn, (
        f"the accepted notification targets {only['ConnectionNotificationArn']!r}, not the topic"
    )
    assert only["ConnectionNotificationType"] == "Topic", (
        f"the accepted notification has type {only['ConnectionNotificationType']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
