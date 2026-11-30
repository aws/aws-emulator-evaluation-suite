"""endpoint-service-notification-publishes-connect-accept-delete-through-topic-to-queue."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "endpoint-service-notification-publishes-connect-accept-delete-through-topic-to-queue"
GROUP = "eventing"
SERVICES = ["ec2", "elbv2", "sns", "sqs"]

_BUDGET_S = 900
_EVENTS = ["Accept", "Connect", "Delete"]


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


def _left(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 60.0))


def _poll(ctx, read, done, what: str, cap_s: float = 420.0):
    """Read until ``done(value)``; fail naming the last value once the wait runs out."""
    deadline = time.monotonic() + _left(ctx, cap_s)
    delay = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen; last read {value!r}")
        time.sleep(delay)
        delay = min(delay * 2, 10.0)


def _retry_dependency(fn) -> None:
    """Delete once the released network interfaces no longer hold the resource."""
    delay = 2.0
    for _ in range(10):
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation":
                raise
        time.sleep(delay)
        delay = min(delay * 2, 60.0)
    fn()


def _endpoint_state(ec2, endpoint_id: str) -> str:
    try:
        found = ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "InvalidVpcEndpointId.NotFound":
            return "gone"
        raise
    return found[0]["State"].lower() if found else "gone"


def _delete_endpoint(ec2, endpoint_id: str) -> None:
    failed = ec2.delete_vpc_endpoints(VpcEndpointIds=[endpoint_id]).get("Unsuccessful", [])
    gone = ("InvalidVpcEndpoint.NotFound", "InvalidVpcEndpointId.NotFound")
    real = [f for f in failed if f["Error"]["Code"] not in gone]
    if real:
        raise AssertionError(f"endpoint delete refused: {real!r}")


def _wait_endpoint_gone(ec2, endpoint_id: str) -> None:
    deadline = time.monotonic() + 300
    pause = 1.0
    while _endpoint_state(ec2, endpoint_id) not in ("gone", "deleted"):
        if time.monotonic() > deadline:
            raise AssertionError("interface endpoint still present after 300 s of deletion")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


def _delete_lb(elbv2, lb_arn: str) -> None:
    elbv2.delete_load_balancer(LoadBalancerArn=lb_arn)
    elbv2.get_waiter("load_balancers_deleted").wait(
        LoadBalancerArns=[lb_arn], WaiterConfig={"Delay": 2, "MaxAttempts": 150}
    )


def _drain(sqs, url: str) -> list[dict]:
    """The PrivateLink payloads the topic delivered, decoded from their SNS envelopes."""
    got = sqs.receive_message(QueueUrl=url, MaxNumberOfMessages=10, WaitTimeSeconds=5)
    out = []
    for m in got.get("Messages", []):
        envelope = json.loads(m["Body"])
        out.append({"topic": envelope["TopicArn"], "event": json.loads(envelope["Message"])})
        sqs.delete_message(QueueUrl=url, ReceiptHandle=m["ReceiptHandle"])
    return out


@tags(
    "axis:happy-path",
    "cap:c4",
    "concern:eventing",
    "concern:data-plane",
    "dp:api",
    "plane:data",
)
def run(ctx) -> None:
    """An endpoint service's connection notification publishes Connect, Accept and Delete to its
    SNS topic, and each event reaches the subscribed queue naming the endpoint and the service.

    Reference: https://docs.aws.amazon.com/vpc/latest/privatelink/create-notification-endpoint-service.html
    """
    ec2 = ctx.client("ec2")
    elbv2 = ctx.client("elbv2")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    label = ctx.unique_name("sim2real-xsvc-vpcen-")
    tag = [{"Key": "sim2real", "Value": CHECK}, {"Key": "Name", "Value": label}]

    def spec(kind: str) -> list[dict]:
        return [{"ResourceType": kind, "Tags": tag}]

    zones = sorted(
        z["ZoneName"]
        for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]}]
        )["AvailabilityZones"]
        if z.get("ZoneType", "availability-zone") == "availability-zone"
    )
    assert zones, "the region reports no available availability zone"

    vpc_id = ec2.create_vpc(CidrBlock="10.71.0.0/16", TagSpecifications=spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(
        _teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound")
    )
    subnet_id = ec2.create_subnet(
        VpcId=vpc_id, CidrBlock="10.71.1.0/24", AvailabilityZone=zones[0],
        TagSpecifications=spec("subnet"),
    )["Subnet"]["SubnetId"]
    ctx.on_cleanup(
        _teardown(
            lambda: _retry_dependency(lambda: ec2.delete_subnet(SubnetId=subnet_id)),
            "InvalidSubnetID.NotFound",
        )
    )

    lb_arn = elbv2.create_load_balancer(
        Name=label[-32:].strip("-"), Type="network", Scheme="internal", Subnets=[subnet_id],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["LoadBalancers"][0]["LoadBalancerArn"]
    ctx.on_cleanup(_teardown(lambda: _delete_lb(elbv2, lb_arn), "LoadBalancerNotFound"))
    elbv2.get_waiter("load_balancer_available").wait(
        LoadBalancerArns=[lb_arn], WaiterConfig={"Delay": 2, "MaxAttempts": 240}
    )

    service = ec2.create_vpc_endpoint_service_configuration(
        NetworkLoadBalancerArns=[lb_arn], AcceptanceRequired=True,
        TagSpecifications=spec("vpc-endpoint-service"),
    )["ServiceConfiguration"]
    service_id, service_name = service["ServiceId"], service["ServiceName"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_vpc_endpoint_service_configurations(ServiceIds=[service_id]),
            "InvalidVpcEndpointServiceId.NotFound",
        )
    )
    service_arn = f"arn:aws:ec2:{ctx.region}:{ctx.account}:vpc-endpoint-service/{service_id}"

    topic_arn = sns.create_topic(Name=label, Tags=[{"Key": "sim2real", "Value": CHECK}])["TopicArn"]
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

    queue_url = sqs.create_queue(QueueName=label, tags={"sim2real": CHECK})["QueueUrl"]
    ctx.on_cleanup(
        _teardown(lambda: sqs.delete_queue(QueueUrl=queue_url),
                  "AWS.SimpleQueueService.NonExistentQueue")
    )
    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]
    sqs.set_queue_attributes(
        QueueUrl=queue_url,
        Attributes={"Policy": json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "sns.amazonaws.com"},
                "Action": "sqs:SendMessage",
                "Resource": queue_arn,
                "Condition": {"ArnEquals": {"aws:SourceArn": topic_arn}},
            }],
        })},
    )
    sub_arn = sns.subscribe(
        TopicArn=topic_arn, Protocol="sqs", Endpoint=queue_arn, ReturnSubscriptionArn=True
    )["SubscriptionArn"]
    ctx.on_cleanup(_teardown(lambda: sns.unsubscribe(SubscriptionArn=sub_arn), "NotFound"))

    notification = ec2.create_vpc_endpoint_connection_notification(
        ServiceId=service_id, ConnectionNotificationArn=topic_arn, ConnectionEvents=_EVENTS
    )["ConnectionNotification"]
    notification_id = notification["ConnectionNotificationId"]
    ctx.on_cleanup(
        _teardown(
            lambda: ec2.delete_vpc_endpoint_connection_notifications(
                ConnectionNotificationIds=[notification_id]
            ),
            "InvalidConnectionNotification",
        )
    )

    endpoint_id = ec2.create_vpc_endpoint(
        VpcEndpointType="Interface", VpcId=vpc_id, ServiceName=service_name,
        SubnetIds=[subnet_id], PrivateDnsEnabled=False, TagSpecifications=spec("vpc-endpoint"),
    )["VpcEndpoint"]["VpcEndpointId"]
    ctx.on_cleanup(_teardown(lambda: _wait_endpoint_gone(ec2, endpoint_id)))
    ctx.on_cleanup(
        _teardown(lambda: _delete_endpoint(ec2, endpoint_id), "InvalidVpcEndpointId.NotFound")
    )

    seen: list[dict] = []

    def collect() -> list[dict]:
        seen.extend(_drain(sqs, queue_url))
        return seen

    _poll(ctx, lambda: _endpoint_state(ec2, endpoint_id), lambda s: s == "pendingacceptance",
          "the endpoint reaching pendingAcceptance")
    # A pendingAcceptance endpoint can still be provisioning; acceptance waits for it to finish.
    delay = 2.0
    for _ in range(10):
        refused = ec2.accept_vpc_endpoint_connections(
            ServiceId=service_id, VpcEndpointIds=[endpoint_id]
        ).get("Unsuccessful", [])
        if not refused or refused[0]["Error"]["Code"] != "Unavailable":
            break
        time.sleep(delay)
        delay = min(delay * 2, 40.0)
    assert refused == [], f"the provider's accept was refused: {refused!r}"
    _poll(ctx, lambda: _endpoint_state(ec2, endpoint_id), lambda s: s == "available",
          "the accepted endpoint becoming available")
    dns_names = {
        d["DnsName"]
        for d in ec2.describe_vpc_endpoints(VpcEndpointIds=[endpoint_id])["VpcEndpoints"][0][
            "DnsEntries"
        ]
    }
    assert dns_names, "the available endpoint lists no DNS entries"
    _delete_endpoint(ec2, endpoint_id)
    _wait_endpoint_gone(ec2, endpoint_id)

    _poll(ctx, collect, lambda s: {p["event"].get("connectionEvent") for p in s} >= set(_EVENTS),
          "Connect, Accept and Delete all reaching the queue", 300.0)
    events = sorted({p["event"]["connectionEvent"] for p in seen})
    assert events == _EVENTS, f"the queue received events {events!r}, expected {_EVENTS!r}"
    topics = {p["topic"] for p in seen}
    assert topics == {topic_arn}, f"deliveries came from {len(topics)} topic(s) other than the own one"
    for p in seen:
        event = p["event"]
        assert event["vpcEndpointId"] == endpoint_id, (
            f"{event['connectionEvent']} names another endpoint, of shape {event['vpcEndpointId'][:5]!r}"
        )
        assert event["serviceName"] == service_name, (
            f"{event['connectionEvent']} names service {event['serviceName']!r}"
        )
        assert event["serviceRegion"] == ctx.region and event["vpcEndpointRegion"] == ctx.region, (
            f"{event['connectionEvent']} names regions {event['serviceRegion']!r} and "
            f"{event['vpcEndpointRegion']!r}, expected {ctx.region!r}"
        )
        listed = {d["dnsName"] for d in event["dnsEntries"]}
        assert listed == dns_names, (
            f"{event['connectionEvent']} lists {len(listed)} DNS name(s) that differ from the "
            f"{len(dns_names)} the endpoint reported"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
