"""endpoint-notification-without-accept-event-withholds-accept-until-events-widened."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "endpoint-notification-without-accept-event-withholds-accept-until-events-widened"
GROUP = "eventing"
SERVICES = ["ec2", "elbv2", "sns", "sqs"]

_BUDGET_S = 900


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, want_s: float) -> float:
    left = ctx.time_left()
    return want_s if left is None else max(1.0, min(want_s, left - 60.0))


def _until(ctx, read, done, what: str, wait_s: float = 420.0):
    """Read until ``done(value)``; fail naming the last value once the wait runs out."""
    deadline = time.monotonic() + _cap(ctx, wait_s)
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _free_subnet(ec2, subnet_id: str) -> None:
    """Delete the subnet once the interfaces released by the endpoint and balancer are gone."""
    pause = 2.0
    for _ in range(10):
        try:
            ec2.delete_subnet(SubnetId=subnet_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation":
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)
    ec2.delete_subnet(SubnetId=subnet_id)


def _state(ec2, endpoint_id: str) -> str:
    try:
        rows = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVpcEndpointId.NotFound":
            return "gone"
        raise
    return rows[0]["State"].lower() if rows else "gone"


def _remove_endpoint(ec2, endpoint_id: str) -> None:
    refused = ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id]).get("Unsuccessful", [])
    missing = ("InvalidVpcEndpoint.NotFound", "InvalidVpcEndpointId.NotFound")
    left = [r for r in refused if r["Error"]["Code"] not in missing]
    if left:
        raise AssertionError(f"endpoint delete refused: {left!r}")


def _endpoint_gone(ec2, endpoint_id: str) -> None:
    deadline = time.monotonic() + 300
    pause = 1.0
    while _state(ec2, endpoint_id) not in ("gone", "deleted"):
        if time.monotonic() > deadline:
            raise AssertionError("interface endpoint still present after 300 s of deletion")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _remove_lb(elbv2, lb_arn: str) -> None:
    elbv2.delete_load_balancer(LoadBalancerArn=lb_arn)
    elbv2.get_waiter("load_balancers_deleted").wait(
        LoadBalancerArns=[lb_arn], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _topic_to_queue(ctx, sns, sqs, name: str, service_arn: str) -> tuple[str, str]:
    """A topic PrivateLink may publish to for this service, feeding a queue of its own."""
    topic_arn = sns.create_topic(Name=name, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
    ctx.on_cleanup(_teardown(lambda: sns.delete_topic(TopicArn=topic_arn), "NotFound"))
    sns.set_topic_attributes(
        TopicArn=topic_arn, AttributeName="Policy",
        AttributeValue=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "vpce.amazonaws.com"},
                "Action": "SNS:Publish",
                "Resource": topic_arn,
                "Condition": {
                    "ArnLike": {"aws:SourceArn": service_arn},
                    "StringEquals": {"aws:SourceAccount": ctx.account},
                },
            }],
        }),
    )
    url = sqs.create_queue(QueueName=name, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=url), "AWS.SimpleQueueService.NonExistentQueue")
    )
    arn = sqs.get_queue_attributes(QueueUrl=url, AttributeNames=["QueueArn"])["Attributes"][
        "QueueArn"
    ]
    sqs.set_queue_attributes(
        QueueUrl=url,
        Attributes={"Policy": json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "sns.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": arn,
                "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
            }],
        })},
    )
    sub = sns.subscribe(TopicArn=topic_arn, Protocol="sqs", Endpoint=arn,
                        ReturnSubscriptionArn=True)["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub), "NotFound"))
    return topic_arn, url


def _events(sqs, url: str, endpoint_id: str) -> list[str]:
    """The connection events for ``endpoint_id`` delivered to the queue since the last read."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=2)
    out = []
    for m in got.get("Messages", []):
        payload = json.loads(json.loads(m["Body"])["Message"])
        if payload.get("vpcEndpointId") == endpoint_id:
            out.append(payload["connectionEvent"])
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return out


@tags(
    "axis:negative-delivery",
    "cap:c4",
    "concern:eventing",
    "concern:negative-classes",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """A connection notification not subscribed to Accept publishes no Accept while a twin on the
    same service does, and adding an event to it makes that event's next occurrence arrive.

    Reference: https://docs.aws.amazon.com/vpc/latest/privatelink/create-notification-endpoint-service.html
    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_ModifyVpcEndpointConnectionNotification.html
    """
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    name = ctx.unique_name("sim2real-xsvc-vpcef-")
    tagset = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": name}]

    def tagged(kind: str) -> list[dict]:
        return [{"ResourceType": kind, "Tags": tagset}]

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z.get("ZoneType", "availability-zone") == "availability-zone"
    )
    assert zones, "the region reports no available availability zone"

    vpc_id = ec2.create_vpc(CidrBlock="10.72.0.0/16", TagSpecifications=tagged("vpc"))["Vpc"][
        "VpcId"
    ]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.72.4.0/24", AvailabilityZone=zones[0],
        TagSpecifications=tagged("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: _free_subnet(ec2, subnet_id), "InvalidSubnetID.NotFound"))

    lb_arn = elbv2.create_load_balancer(
        Name=name[-32:].strip("-"), Type="network", Scheme="internal", Subnets=[subnet_id],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(_teardown(lambda: _remove_lb(elbv2, lb_arn), "LoadBalancerNotFound"))
    elbv2.get_waiter("load_balancer_available").wait(
        LoadBalancerArns=[lb_arn], WaiterConfig={"Delay": 2, "MaxAttempts": 240}
    )

    config = ec2.create_vpc_endpoint_service_configuration(
        NetworkLoadBalancerArns=[lb_arn], AcceptanceRequired=True,
        TagSpecifications=tagged("vpc-endpoint-service"),
    )["ServiceConfiguration"]
    service_id = config["ServiceId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_vpc_endpoint_service_configurations(ServiceIds=[service_id]),
            "InvalidVpcEndpointServiceId.NotFound",
        )
    )
    service_arn = f"arn:aws:ec2:{ctx.region}:{ctx.account}:vpc-endpoint-service/{service_id}"

    full_topic, full_url = _topic_to_queue(ctx, sns, sqs, f"{name}-all", service_arn)
    narrow_topic, narrow_url = _topic_to_queue(ctx, sns, sqs, f"{name}-cn", service_arn)

    def notify(topic: str, events: list[str]) -> str:
        made = ec2.create_vpc_endpoint_connection_notification(
            ServiceId=service_id, ConnectionNotificationArn=topic, ConnectionEvents=events
        )["ConnectionNotification"]["ConnectionNotificationId"]
        ctx.on_cleanup(
            _teardown(
                lambda nid=made: ec2.delete_vpc_endpoint_connection_notifications(
                    ConnectionNotificationIds=[nid]
                ),
                "InvalidConnectionNotification",
            )
        )
        return made

    notify(full_topic, ["Accept", "Connect", "Delete"])
    narrow_id = notify(narrow_topic, ["Connect"])

    endpoint_id = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface", VpcId=vpc_id, ServiceName=config["ServiceName"],
        SubnetIds=[subnet_id], PrivateDnsEnabled=False, TagSpecifications=tagged("vpc-endpoint"),
    )["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(_teardown(lambda: _endpoint_gone(ec2, endpoint_id)))
    ctx.on_cleanup(
        _teardown(lambda: _remove_endpoint(ec2, endpoint_id), "InvalidVpcEndpointId.NotFound")
    )

    full_seen: list[str] = []
    narrow_seen: list[str] = []

    def full() -> list[str]:
        full_seen.extend(_events(sqs, full_url, endpoint_id))
        return full_seen

    def narrow() -> list[str]:
        narrow_seen.extend(_events(sqs, narrow_url, endpoint_id))
        return narrow_seen

    # Both notifications deliver Connect: each topic-to-queue path works before Accept.
    _until(ctx, full, lambda s: "Connect" in s, "Connect reaching the full notification's queue")
    _until(ctx, narrow, lambda s: "Connect" in s, "Connect reaching the narrow notification's queue")

    _until(ctx, lambda: _state(ec2, endpoint_id), lambda s: s == "pendingacceptance",
           "the endpoint reaching pendingAcceptance")
    # A pendingAcceptance endpoint can still be provisioning; acceptance waits for it to finish.
    pause = 2.0
    for _ in range(10):
        refused = ec2.accept_vpc_endpoint_connections(
            ServiceId=service_id, VpcEndpointIds=[endpoint_id]
        ).get("Unsuccessful", [])
        if not refused or refused[0]["Error"]["Code"] != "Unavailable":
            break
        time.sleep(pause)
        pause = min(pause * 2, 40.0)
    assert refused == [], f"the provider's accept was refused: {refused!r}"
    accepted_at = time.monotonic()
    _until(ctx, full, lambda s: "Accept" in s, "Accept reaching the full notification's queue")
    latency = time.monotonic() - accepted_at

    # The twin's Accept is the barrier; hold the narrow queue for three times its latency.
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        narrow()
        time.sleep(1)
    assert "Accept" not in narrow_seen, (
        f"the notification without Accept delivered {narrow_seen!r}"
    )

    _until(ctx, lambda: _state(ec2, endpoint_id), lambda s: s == "available",
           "the accepted endpoint becoming available")
    ec2.modify_vpc_endpoint_connection_notification(
        ConnectionNotificationId=narrow_id, ConnectionEvents=["Connect", "Delete"]
    )
    widened = ec2.describe_vpc_endpoint_connection_notifications(
        ConnectionNotificationId=narrow_id
    )["ConnectionNotificationSet"][0]
    assert sorted(widened["ConnectionEvents"]) == ["Connect", "Delete"], (
        f"after widening to Connect and Delete the notification lists {widened['ConnectionEvents']!r}"
    )

    _remove_endpoint(ec2, endpoint_id)
    _endpoint_gone(ec2, endpoint_id)
    _until(ctx, full, lambda s: "Delete" in s, "Delete reaching the full notification's queue")
    _until(ctx, narrow, lambda s: "Delete" in s, "Delete reaching the widened notification's queue")
    assert sorted(set(narrow_seen)) == ["Connect", "Delete"], (
        f"the narrow notification delivered {narrow_seen!r}; Accept was never subscribed"
    )
    assert sorted(set(full_seen)) == ["Accept", "Connect", "Delete"], (
        f"the full notification delivered {full_seen!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
