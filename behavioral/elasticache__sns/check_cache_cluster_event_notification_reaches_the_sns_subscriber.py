"""cache-cluster-event-notification-reaches-the-sns-subscriber."""
from __future__ import annotations

import json
import random
import time
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cache-cluster-event-notification-reaches-the-sns-subscriber"
GROUP = "e2e"
SERVICES = ["elasticache", "sns"]

_NODE_TYPE = "cache.t3.micro"
_REDIS_PORT = 6379

_CLUSTER_AVAILABLE_BUDGET_S = 1200
_REBOOT_BUDGET_S = 600
_TOPIC_STATUS_BUDGET_S = 600
_DELIVERY_BUDGET_S = 600
_EVENT_LOG_BUDGET_S = 600
# The absence window is 3x the MEASURED delivery latency, floored so a lucky-fast positive cannot
# shrink it to nothing and ceilinged so the check stays inside its declared budget.
_ABSENCE_FLOOR_S = 240
_ABSENCE_CEILING_S = 600


def _utcnow() -> datetime:
    """An aware UTC timestamp, used as the `StartTime` floor for DescribeEvents.

    Taken live before each arm so one arm's event cannot satisfy another arm's event-log check.
    """
    return datetime.now(timezone.utc)


# ElastiCache is VPC-only: CreateCacheCluster needs a cache subnet group even with no data-plane use.

# ---- verdict constructors ------------------------------------------------------------------


def _no_capacity(msg: str):
    """InsufficientCacheClusterCapacity: no node of the requested type could be placed."""
    return AssertionError(msg)


# ---- error-code helpers ---------------------------------------------------------------------


def _fault_base(code: str) -> str:
    """Strip the modeled Fault/Exception suffix so error codes compare on their base."""
    for suffix in ("Exception", "Fault"):
        if code and code.endswith(suffix) and len(code) > len(suffix):
            return code[: -len(suffix)]
    return code


def _code_of(exc: ClientError) -> str:
    return _fault_base(exc.response.get("Error", {}).get("Code") or "")


def _msg_of(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Message") or str(exc)


def _error_code(call) -> str:
    """The error code `call` raises. RAISES on unexpected success, so acceptance is never mistaken
    for a code mismatch."""
    try:
        result = call()
    except ClientError as exc:
        return _code_of(exc)
    raise AssertionError(
        f"the call was expected to be REFUSED and instead succeeded, returning {result!r}"
    )


def _poll(probe, predicate, *, timeout_s: float, interval_s: float):
    """Poll `probe` until `predicate`. Returns the last matching observation, or None on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            return None
        time.sleep(interval_s)


def _paginate(client, op: str, key: str, **kwargs):
    """Every page of `op`, flattened on `key`, so other resources in the account cannot push ours
    past the first page."""
    try:
        pager = client.get_paginator(op)
    except Exception:  # noqa: BLE001 -- no paginator modeled; fall back to one call
        return getattr(client, op)(**kwargs).get(key, [])
    out = []
    for page in pager.paginate(**kwargs):
        out.extend(page.get(key, []))
    return out


# ---- the check-owned network ----------------------------------------------------------------

_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]

_POLL_S = 10
_FAST_POLL_S = 2
_TEARDOWN_S = 1200


def _usable_azs(ec2, want: int = 2) -> list[str]:
    """`want` availability zones this account can place a subnet in.

    ElastiCache has no per-AZ node-type offering catalogue, so two zones go in the subnet group and
    ElastiCache chooses. Never a hardcoded zone name: AZ names are per-account aliases.
    """
    zones = _paginate(
        ec2, "describe_availability_zones", "AvailabilityZones",
        Filters=[
            {"Name": "state", "Values": ["available"]},
            {"Name": "opt-in-status", "Values": ["opt-in-not-required"]},
        ],
    )
    names = sorted(z["ZoneName"] for z in zones)
    assert len(names) >= 1, (
        f"no available, non-opt-in availability zone in {ec2.meta.region_name!r}: {zones!r}; "
        f"this region cannot host the in-VPC executor"
    )
    return names[:want]


def _create_network(ctx, ec2) -> dict:
    """A fresh VPC with one subnet per usable zone (up to two) and one security group."""
    cidr = f"10.{random.randrange(20, 250)}.0.0/16"
    vpc_id = ec2.create_vpc(
        CidrBlock=cidr,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": _MANAGED_TAGS}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "delete_vpc", VpcId=vpc_id))
    subnet_ids = []
    for octet, az in enumerate(_usable_azs(ec2), start=1):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id,
            CidrBlock=f"10.{cidr.split('.')[1]}.{octet}.0/24",
            AvailabilityZone=az,
            TagSpecifications=[{"ResourceType": "subnet", "Tags": _MANAGED_TAGS}],
        )["Subnet"]["SubnetId"]
        ctx.on_cleanup(lambda sid=subnet_id: _delete_net(ec2, "delete_subnet", SubnetId=sid))
        subnet_ids.append(subnet_id)
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-ecsns-sg-"),
        Description="sim2real check-owned security group for one ElastiCache node",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _MANAGED_TAGS}],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "delete_security_group", GroupId=sg_id))
    return {"vpc_id": vpc_id, "subnet_ids": subnet_ids, "sg_id": sg_id}


def _create_cache_subnet_group(ctx, ec, net: dict) -> str:
    name = ctx.unique_name("sim2real-behav-ecsns-sng-")
    ec.create_cache_subnet_group(
        CacheSubnetGroupName=name,
        CacheSubnetGroupDescription="sim2real check-owned subnet group",
        SubnetIds=net["subnet_ids"],
        Tags=_MANAGED_TAGS,
    )
    ctx.on_cleanup(lambda: _delete_cache_subnet_group(ec, name))
    return name


def _delete_cache_subnet_group(ec, name: str) -> None:
    try:
        ec.delete_cache_subnet_group(CacheSubnetGroupName=name)
    except ClientError as exc:
        if _code_of(exc) != "CacheSubnetGroupNotFound":
            raise


# ---- ElastiCache control-plane helpers ------------------------------------------------------


def _describe_cluster(ec, cluster_id: str, **extra):
    try:
        items = ec.describe_cache_clusters(CacheClusterId=cluster_id, **extra).get(
            "CacheClusters", []
        )
    except ClientError as exc:
        if "NotFound" in _code_of(exc):
            return None
        raise
    return items[0] if items else None


def _wait_cluster_available(ec, cluster_id: str, *, timeout_s: float):
    c = _poll(
        lambda: _describe_cluster(ec, cluster_id),
        lambda x: x is not None and x.get("CacheClusterStatus") == "available",
        timeout_s=timeout_s,
        interval_s=_POLL_S,
    )
    if c is None:
        raise AssertionError(
            f"cache cluster {cluster_id} did not reach CacheClusterStatus='available' within "
            f"{timeout_s}s",
        )
    return c


def _delete_cluster_and_wait(ec, cluster_id: str, timeout_s: float = _TEARDOWN_S):
    """Delete the cluster and wait until it is gone, so the subnet group and the network behind it
    can be deleted next. RAISES on timeout."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            ec.delete_cache_cluster(CacheClusterId=cluster_id)
            break
        except ClientError as exc:
            code = _code_of(exc)
            if code == "CacheClusterNotFound":
                return
            if code != "InvalidCacheClusterState" or time.monotonic() >= deadline:
                raise
            time.sleep(20)
    while _describe_cluster(ec, cluster_id) is not None:
        if time.monotonic() >= deadline:
            raise RuntimeError(
                f"cache cluster {cluster_id} still exists {timeout_s}s after DeleteCacheCluster"
            )
        time.sleep(_POLL_S)


# ---- this check's own helpers ----------------------------------------------------------------


def _ensure_topic_and_queue(ctx, sns, sqs, account: str) -> tuple[str, str]:
    """``(topic_arn, queue_url)`` with the queue subscribed to the topic. Teardown registered.

    SQS is the observable side channel. `RawMessageDelivery` stays false so the SNS envelope's
    `TopicArn` can be asserted.
    """
    topic_arn = sns.create_topic(
        Name=ctx.unique_name("sim2real-behav-ecsns-"),
        Tags=_MANAGED_TAGS,
    )["TopicArn"]
    ctx.on_cleanup(lambda: _delete_topic(sns, topic_arn))

    queue_url = sqs.create_queue(
        QueueName=ctx.unique_name("sim2real-behav-ecsqs-"),
        tags={t["Key"]: t["Value"] for t in _MANAGED_TAGS},
    )["QueueUrl"]
    ctx.on_cleanup(lambda: _delete_queue(sqs, queue_url))

    queue_arn = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["QueueArn"]
    )["Attributes"]["QueueArn"]

    # Scoped to this one topic by SourceArn so no other topic in the account can write here and
    # satisfy the assertions.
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
    ctx.on_cleanup(lambda: _unsubscribe(sns, sub_arn))
    assert account in queue_arn, (
        f"the queue ARN {queue_arn!r} does not belong to the caller's account {account!r}; the "
        f"subscription would be pointing somewhere this check does not own"
    )
    return topic_arn, queue_url


def _delete_topic(sns, arn: str):
    try:
        sns.delete_topic(TopicArn=arn)
    except ClientError as exc:
        if _code_of(exc) not in ("NotFound", "InvalidParameter"):
            raise


def _delete_queue(sqs, url: str):
    try:
        sqs.delete_queue(QueueUrl=url)
    except ClientError as exc:
        if "NonExistentQueue" not in _code_of(exc):
            raise


def _unsubscribe(sns, arn: str):
    try:
        sns.unsubscribe(SubscriptionArn=arn)
    except ClientError as exc:
        if _code_of(exc) not in ("NotFound", "InvalidParameter"):
            raise


def _drain(sqs, queue_url: str, *, rounds: int = 4) -> int:
    """Receive and delete everything currently visible. Returns how many were removed.

    Several rounds because one receive returns at most 10 messages and samples a subset of hosts.
    """
    removed = 0
    for _ in range(rounds):
        batch = sqs.receive_message(
            QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
        ).get("Messages") or []
        if not batch:
            break
        for m in batch:
            sqs.delete_message(QueueUrl=queue_url, ReceiptHandle=m["ReceiptHandle"])
            removed += 1
    return removed


def _notifications(sqs, queue_url: str, topic_arn: str, cluster_id: str) -> list[dict]:
    """Every visible SNS notification for `cluster_id` that arrived through `topic_arn`.

    Messages are received but NOT deleted, so the queue's own message count stays meaningful.
    """
    out: list[dict] = []
    for _ in range(4):
        batch = sqs.receive_message(
            QueueUrl=queue_url, MaxNumberOfMessages=10, WaitTimeSeconds=5,
            VisibilityTimeout=0,
        ).get("Messages") or []
        if not batch:
            break
        for m in batch:
            try:
                envelope = json.loads(m.get("Body") or "")
            except ValueError:
                out.append({"_raw": m.get("Body"), "_not_json": True})
                continue
            if not isinstance(envelope, dict) or envelope.get("TopicArn") != topic_arn:
                continue
            message = str(envelope.get("Message") or "")
            if cluster_id in message:
                out.append({"envelope": envelope, "message": message})
    return out


def _queue_depth(sqs, queue_url: str) -> int:
    """`ApproximateNumberOfMessages`, the queue's own count, independent of which hosts a receive
    sampled."""
    attrs = sqs.get_queue_attributes(
        QueueUrl=queue_url, AttributeNames=["ApproximateNumberOfMessages"],
    )["Attributes"]
    return int(attrs["ApproximateNumberOfMessages"])


def _await_notification(sqs, queue_url: str, topic_arn: str, cluster_id: str, *,
                        why: str) -> tuple[dict, float]:
    """(notification, seconds) for the first matching notification. RAISES on expiry."""
    started = time.monotonic()
    deadline = started + _DELIVERY_BUDGET_S
    while True:
        hits = _notifications(sqs, queue_url, topic_arn, cluster_id)
        if hits:
            return hits[0], time.monotonic() - started
        if time.monotonic() >= deadline:
            break
        time.sleep(_FAST_POLL_S)
    raise AssertionError(
        f"no SNS notification mentioning cluster {cluster_id!r} arrived through topic "
        f"{topic_arn!r} within {_DELIVERY_BUDGET_S}s. Queue depth is "
        f"{_queue_depth(sqs, queue_url)}. {why}"
    )


def _event_names(ec, cluster_id: str, since) -> list[str]:
    """ElastiCache's own event log for this cluster since `since`, as event-name strings.

    The producer-side control: proves an event occurred independently of its delivery.
    """
    return [
        str(e.get("Message") or "")
        for e in _paginate(ec, "describe_events", "Events",
                           SourceIdentifier=cluster_id, SourceType="cache-cluster",
                           StartTime=since)
    ]


def _await_event_logged(ec, cluster_id: str, since, *, why: str) -> list[str]:
    """Bounded retry until ElastiCache's own event log records SOMETHING for this cluster. RAISES."""
    names = _poll(
        lambda: _event_names(ec, cluster_id, since),
        lambda n: bool(n),
        timeout_s=_EVENT_LOG_BUDGET_S,
        interval_s=_POLL_S,
    )
    if names is None:
        raise AssertionError(
            f"ElastiCache's own DescribeEvents recorded NOTHING for cluster {cluster_id} within "
            f"{_EVENT_LOG_BUDGET_S}s of the operation. {why}",
        )
    return names


def _await_topic_status(ec, cluster_id: str, expected: str) -> dict:
    """Poll `NotificationConfiguration.TopicStatus` to `expected`. RAISES on expiry."""
    def probe():
        cluster = _describe_cluster(ec, cluster_id)
        return (cluster or {}).get("NotificationConfiguration")

    cfg = _poll(probe, lambda c: c is not None and c.get("TopicStatus") == expected,
                timeout_s=_TOPIC_STATUS_BUDGET_S, interval_s=_POLL_S)
    if cfg is None:
        current = _describe_cluster(ec, cluster_id) or {}
        raise AssertionError(
            f"cluster {cluster_id} never reported NotificationConfiguration.TopicStatus="
            f"{expected!r} within {_TOPIC_STATUS_BUDGET_S}s; last seen "
            f"{current.get('NotificationConfiguration')!r}",
        )
    return cfg


def _reboot(ec, cluster_id: str) -> None:
    """Reboot the single node and wait for the cluster to return to `available`. RAISES on expiry."""
    node = _describe_cluster(ec, cluster_id, ShowCacheNodeInfo=True) or {}
    nodes = [n["CacheNodeId"] for n in (node.get("CacheNodes") or []) if n.get("CacheNodeId")]
    assert nodes, (
        f"DescribeCacheClusters reports no CacheNodes with an id for {cluster_id}: "
        f"{node.get('CacheNodes')!r}. RebootCacheCluster needs the node ids the target itself "
        f"reports -- never a guessed '0001'"
    )
    ec.reboot_cache_cluster(CacheClusterId=cluster_id, CacheNodeIdsToReboot=nodes)
    _wait_cluster_available(ec, cluster_id, timeout_s=_REBOOT_BUDGET_S)


# sweep:never — provisions a billable ElastiCache cache node and reboots it three times; 40-55 min of
# wall clock and real spend per run.
@tags("axis:negative-delivery", "cap:c1", "cap:c4", "concern:eventing", "dp:api", "plane:data",
      "sweep:never")
def run(ctx) -> None:
    """An ElastiCache reboot event is delivered via the cluster's SNS topic to an SQS subscriber, is
    NOT delivered while NotificationTopicStatus is inactive (yet still appears in DescribeEvents),
    and is delivered again once the topic is reactivated.

    Reference: https://docs.aws.amazon.com/AmazonElastiCache/latest/dg/ECEvents.SNS.html
    """
    try:
        _body(ctx)
    finally:
        ctx.run_cleanups()


def _body(ctx) -> None:
    ec = ctx.client("elasticache")
    ec2 = ctx.client("ec2")
    sns = ctx.client("sns")
    sqs = ctx.client("sqs")
    account = ctx.client("sts").get_caller_identity()["Account"]

    # ---- 1. the network and the consumer (free) -------------------------------------------
    net = _create_network(ctx, ec2)
    assert net["subnet_ids"], f"network {net['vpc_id']} has no subnet: {net!r}"
    subnet_group = _create_cache_subnet_group(ctx, ec, net)
    topic_arn, queue_url = _ensure_topic_and_queue(ctx, sns, sqs, account)

    # ---- 2. the subject (billable), naming the topic from birth --------------------------
    cluster_id = ctx.unique_name("sim2real-behav-ecc-sns-")
    try:
        created = ec.create_cache_cluster(
            CacheClusterId=cluster_id,
            Engine="redis",
            CacheNodeType=_NODE_TYPE,
            NumCacheNodes=1,
            Port=_REDIS_PORT,
            CacheSubnetGroupName=subnet_group,
            SecurityGroupIds=[net["sg_id"]],
            NotificationTopicArn=topic_arn,
            TransitEncryptionEnabled=False,
            Tags=_MANAGED_TAGS,
        )["CacheCluster"]
    except ClientError as exc:
        if _code_of(exc) != "InsufficientCacheClusterCapacity":
            raise
        raise _no_capacity(
            f"no {_NODE_TYPE} capacity for subnet group {subnet_group} in account {account}: "
            f"{_msg_of(exc)}",
        ) from exc
    ctx.on_cleanup(lambda: _delete_cluster_and_wait(ec, cluster_id))
    assert created["CacheClusterId"] == cluster_id, (
        f"CreateCacheCluster must echo the requested id {cluster_id!r}, got "
        f"{created.get('CacheClusterId')!r}"
    )
    assert created["CacheClusterStatus"] == "creating", (
        f"CreateCacheCluster must report CacheClusterStatus='creating', got "
        f"{created['CacheClusterStatus']!r}"
    )

    _wait_cluster_available(ec, cluster_id, timeout_s=_CLUSTER_AVAILABLE_BUDGET_S)
    cfg = _await_topic_status(ec, cluster_id, "active")
    assert cfg.get("TopicArn") == topic_arn, (
        f"the cluster must report the topic it was given: expected {topic_arn!r}, got "
        f"{cfg.get('TopicArn')!r}. A configuration naming a different topic would make every "
        f"absence assertion below trivially true"
    )

    # ---- 3. arm A: a real event, DELIVERED, and its latency measured ----------------------
    _drain(sqs, queue_url)
    before_reboot = _utcnow()
    _reboot(ec, cluster_id)
    logged_a = _await_event_logged(
        ec, cluster_id, before_reboot,
        why="a RebootCacheCluster that completed must appear in ElastiCache's own event log",
    )
    notification, latency_s = _await_notification(
        sqs, queue_url, topic_arn, cluster_id,
        why=(
            f"the cluster reports NotificationConfiguration.TopicStatus='active' for "
            f"{topic_arn!r}, and ElastiCache's own event log recorded {logged_a[:3]!r} for this "
            f"reboot. A target that stores the topic ARN and publishes nothing is exactly what this "
            f"arm exists to detect"
        ),
    )
    envelope = notification["envelope"]
    assert envelope.get("Type") == "Notification", (
        f"the queued body must be an SNS Notification envelope, got Type="
        f"{envelope.get('Type')!r}: {envelope!r}"
    )
    assert envelope.get("TopicArn") == topic_arn, (
        f"the envelope must name OUR topic {topic_arn!r}, got {envelope.get('TopicArn')!r}. In a "
        f"shared account another check's notification must not be able to satisfy this one"
    )
    # The event name is not pinned: correlation is on the cluster id and the `ElastiCache:` prefix.
    assert "ElastiCache:" in notification["message"], (
        f"the delivered message must carry an ElastiCache event name (the documented form is "
        f"`ElastiCache:<Event>`), got {notification['message'][:300]!r}. ElastiCache's own event log "
        f"recorded {logged_a[:3]!r} for the same reboot"
    )

    # ---- 4. arm B: notifications inactive -- recorded, but NOT delivered ------------------
    ec.modify_cache_cluster(
        CacheClusterId=cluster_id, ApplyImmediately=True, NotificationTopicStatus="inactive",
    )
    _await_topic_status(ec, cluster_id, "inactive")
    drained = _drain(sqs, queue_url)
    assert _queue_depth(sqs, queue_url) == 0, (
        f"the queue must be empty before the absence window opens; it still reports "
        f"{_queue_depth(sqs, queue_url)} message(s) after draining {drained}. An absence asserted "
        f"over a dirty queue proves nothing"
    )

    before_second = _utcnow()
    _reboot(ec, cluster_id)
    # THE PRODUCER-SIDE CONTROL. This is what separates "correctly suppressed" from "nothing
    # happened": ElastiCache must still be RECORDING the event it is not delivering.
    logged_b = _await_event_logged(
        ec, cluster_id, before_second,
        why=(
            "notifications are inactive, which must suppress DELIVERY and not the event itself. A "
            "target that stops recording events when a topic goes inactive has broken its own event "
            "log, and the absence below would then prove nothing at all"
        ),
    )

    # The window is 3x the measured delivery latency, floored and capped, and POLLED so an early
    # delivery is reported immediately.
    window_s = min(_ABSENCE_CEILING_S, max(_ABSENCE_FLOOR_S, 3 * latency_s))
    deadline = time.monotonic() + window_s
    while time.monotonic() < deadline:
        time.sleep(_FAST_POLL_S)
        early = _notifications(sqs, queue_url, topic_arn, cluster_id)
        assert not early, (
            f"notifications are INACTIVE and a message for cluster {cluster_id!r} still arrived "
            f"through {topic_arn!r} after "
            f"{window_s - (deadline - time.monotonic()):.0f}s of the {window_s:.0f}s window: "
            f"{early[0]['message'][:300]!r}"
        )
    # Two independent observables, because a receive samples a subset of SQS hosts and could miss a
    # message the queue is nevertheless holding.
    assert not _notifications(sqs, queue_url, topic_arn, cluster_id), (
        f"notifications were set inactive and a matching message was still delivered within "
        f"{window_s:.0f}s -- three times the {latency_s:.1f}s the positive arm actually took on this "
        f"same wiring, so this is not slow delivery. ElastiCache recorded {logged_b[:3]!r} for the "
        f"reboot, which is the event that must NOT have been published"
    )
    assert _queue_depth(sqs, queue_url) == 0, (
        f"the queue's own ApproximateNumberOfMessages is {_queue_depth(sqs, queue_url)} after "
        f"{window_s:.0f}s with notifications inactive; it must be 0. The reboot DID happen -- "
        f"ElastiCache's event log shows {logged_b[:3]!r} -- so anything in the queue was published "
        f"by a configuration the target reports as inactive"
    )

    # ---- 5. arm C: repair ONLY the withheld thing, and demand delivery back --------------
    ec.modify_cache_cluster(
        CacheClusterId=cluster_id, ApplyImmediately=True, NotificationTopicStatus="active",
    )
    _await_topic_status(ec, cluster_id, "active")

    before_third = _utcnow()
    _reboot(ec, cluster_id)
    logged_c = _await_event_logged(
        ec, cluster_id, before_third,
        why="the third reboot must be recorded, as the first two were",
    )

    # Distinguishes "delivery was correctly suppressed" from "this target has no delivery path at
    # all": the latter passed arm B and fails here.
    restored, restored_s = _await_notification(
        sqs, queue_url, topic_arn, cluster_id,
        why=(
            f"notifications were set back to active and the cluster reports TopicStatus='active'. "
            f"Arm B proved {window_s:.0f}s of correct absence, but a target with no delivery path at "
            f"all would have produced that absence too, so the stream must now be demonstrably "
            f"back. Arm A's measured latency was {latency_s:.1f}s. ElastiCache logged "
            f"{logged_c[:3]!r} for this reboot"
        ),
    )
    assert restored["envelope"].get("TopicArn") == topic_arn, (
        f"the restored notification must arrive through {topic_arn!r}, got "
        f"{restored['envelope'].get('TopicArn')!r}"
    )
    assert "ElastiCache:" in restored["message"], (
        f"the restored notification must carry an ElastiCache event name, got "
        f"{restored['message'][:300]!r}. Latencies measured this run: {latency_s:.1f}s in arm A, "
        f"{restored_s:.1f}s in arm C, with {window_s:.0f}s of proven absence in between while "
        f"ElastiCache's own event log kept recording ({logged_b[:2]!r})"
    )
    assert _queue_depth(sqs, queue_url) >= 1, (
        f"the queue's own ApproximateNumberOfMessages must be at least 1 now that a notification "
        f"has been delivered, got {_queue_depth(sqs, queue_url)}. This is the same independent "
        f"observable arm B asserted at 0, so asserting it moved is what proves that arm measured a "
        f"suppression rather than a broken queue"
    )


# Network deletes wait (bounded) for AWS-managed ENIs to leave and retry DependencyViolation:
# dependents delete asynchronously, and a swallowed DependencyViolation leaks the VPC.
_NET_TEARDOWN_S = 630.0
_NET_ENI_FILTER = {"VpcId": "vpc-id", "SubnetId": "subnet-id", "GroupId": "group-id"}
_NET_DEADLINES: dict = {}


def _delete_net(client, op, **ident):
    import time as _time

    from botocore.exceptions import ClientError as _ClientError

    held = _NET_DEADLINES.get(id(client))
    if held is None or held[0] is not client:
        held = _NET_DEADLINES[id(client)] = (client, _time.monotonic() + _NET_TEARDOWN_S)
    deadline = held[1]
    flt = [{"Name": _NET_ENI_FILTER[k], "Values": [v]} for k, v in ident.items() if k in _NET_ENI_FILTER]
    while _net_enis(client, flt) and _time.monotonic() < deadline:
        _time.sleep(10)
    while True:
        try:
            return getattr(client, op)(**ident)
        except _ClientError as exc:
            code = exc.response.get("Error", {}).get("Code", "")
            if code != "DependencyViolation":
                raise
            if _time.monotonic() >= deadline:
                # Same exception type and code, so a caller catching ClientError still collects it.
                raise type(exc)(
                    {**exc.response, "Error": {**exc.response.get("Error", {}), "Message": (
                        f"{op}({ident}): DependencyViolation after {_NET_TEARDOWN_S}s; "
                        f"ENIs still attached: {_net_enis(client, flt)}"
                    )}},
                    exc.operation_name,
                ) from exc
        _time.sleep(10)


def _net_enis(client, flt):
    from botocore.exceptions import ClientError as _ClientError

    if not flt:
        return []
    try:
        enis = client.describe_network_interfaces(Filters=flt)["NetworkInterfaces"]
    except _ClientError:
        return []  # a diagnostic only: the delete itself still reports its own failure
    return [f"{e['NetworkInterfaceId']}:{e.get('InterfaceType') or e.get('Description', '')[:40]}" for e in enis]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
