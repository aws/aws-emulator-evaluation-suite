"""topic-retention-ms-expires-old-messages."""
from __future__ import annotations

import base64
import json
import ssl
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "topic-retention-ms-expires-old-messages"
GROUP = "visibility-timeout-ttl"
SERVICES = ["kafka"]


def _route(ctx, bootstrap: str) -> list[str]:
    """Each broker of a bootstrap string as ctx.endpoint_host gives it (SimParity CONTRACT.md)."""
    pairs = (b.rpartition(":")[::2] for b in bootstrap.split(","))
    return ["%s:%d" % ctx.endpoint_host(h, int(p)) for h, p in pairs]


# timing:real-time — retention: 300 s
@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:data-plane", "dp:native", "net:private", "plane:data", "timing:real-time")
def run(ctx) -> None:
    """Five records produced to a topic with retention.ms=30000 and a short segment.ms are deleted by the
    broker's retention sweep: the partition's earliest offset reaches 5 within 420 s, past Kafka's
    300000 ms log.retention.check.interval.ms."""
    from kafka import KafkaConsumer, KafkaProducer, TopicPartition
    kafka = ctx.client("kafka")
    net = ctx.network()
    vpc_id, subnet_ids = net.vpc_id, net.private_subnet_ids[:2]
    sg_id = _create_runner_security_group(ctx, vpc_id, ctx.unique_name("sim2real-kafka-ret-sg-"))
    cluster_arn = _create_msk_cluster(
        ctx,
        ctx.unique_name("sim2real-kafka-ret-"),
        subnet_ids,
        sg_id,
    )

    topic_name = ctx.unique_name("sim2real-ret-topic-")
    # `Configs` is BASE64 of a JSON object of string values: real AWS rejects Kafka property text
    # with "The provided configurations are invalid" and segment.bytes=1 with "Value must be at
    # least 14". segment.ms closes the old records' segment once the flush record arrives.
    configs_raw = json.dumps({
        "retention.ms": "30000",
        "segment.bytes": "1048576",
        "segment.ms": "30000",
        "cleanup.policy": "delete",
        "file.delete.delay.ms": "0",
    })
    kafka.create_topic(
        ClusterArn=cluster_arn,
        TopicName=topic_name,
        PartitionCount=1,
        ReplicationFactor=1,
        Configs=base64.b64encode(configs_raw.encode()).decode(),
    )
    ctx.on_cleanup(lambda: _delete_topic_ignore(ctx, cluster_arn, topic_name))
    _wait_topic_active(ctx, cluster_arn, topic_name)

    bootstrap = None
    deadline = time.monotonic() + 300.0
    while not bootstrap and time.monotonic() < deadline:
        bootstrap = kafka.get_bootstrap_brokers(ClusterArn=cluster_arn).get("BootstrapBrokerStringSaslIam")
        if not bootstrap:
            time.sleep(15)  # the bootstrap string can lag the cluster reaching ACTIVE
    assert bootstrap, "cluster returned no SASL/IAM bootstrap broker string"
    brokers = _route(ctx, bootstrap)

    producer = KafkaProducer(
        bootstrap_servers=brokers,
        security_protocol="SASL_SSL",
        ssl_context=ssl._create_unverified_context(),
        sasl_mechanism="OAUTHBEARER",
        sasl_oauth_token_provider=_iam_token_provider(kafka),
        api_version=(2, 8, 1),
        request_timeout_ms=30000,
    )
    try:
        for i in range(5):
            producer.send(topic_name, value=f"old-{i}".encode()).get(timeout=30)
        producer.flush()
        # Wait past the configured retention.ms (30s) before appending the
        # "flush" record: every append forces the previous, expired
        # segment to close, making the 5 old messages eligible for deletion
        # while the flush record itself lives in a fresh, still-active
        # segment that retention never deletes.
        time.sleep(35)
        producer.send(topic_name, value=b"flush").get(timeout=30)
        producer.flush()
    finally:
        producer.close(timeout=10)

    partition = TopicPartition(topic_name, 0)
    consumer = KafkaConsumer(
        bootstrap_servers=brokers,
        security_protocol="SASL_SSL",
        ssl_context=ssl._create_unverified_context(),
        sasl_mechanism="OAUTHBEARER",
        sasl_oauth_token_provider=_iam_token_provider(kafka),
        api_version=(2, 8, 1),
    )
    consumer.assign([partition])
    try:
        earliest = None
        deadline = time.monotonic() + 420  # bounded past the 5-minute default sweep interval
        while time.monotonic() < deadline:
            earliest = consumer.beginning_offsets([partition])[partition]
            if earliest >= 5:
                break
            time.sleep(10)
    finally:
        consumer.close()

    assert earliest is not None and earliest >= 5, (
        f"expected the earliest available offset to advance past the 5 expired "
        f"messages once retention.ms elapsed and the sweep ran, got {earliest}"
    )


def _create_runner_security_group(ctx, vpc_id: str, name: str) -> str:
    """A group admitting only the in-VPC runner on 9098, the SASL/IAM port. Its
    delete runs after the cluster is gone and retries while ENIs drain."""
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    sg_id = ec2.create_security_group(GroupName=name, Description="sim2real kafka behavioral check", VpcId=vpc_id)["GroupId"]

    def _cleanup():
        deadline = time.monotonic() + 600.0
        while True:
            try:
                ec2.delete_security_group(GroupId=sg_id)
                return
            except ClientError as exc:
                code = exc.response.get("Error", {}).get("Code")
                if code == "InvalidGroup.NotFound":
                    return
                if code != "DependencyViolation" or time.monotonic() >= deadline:
                    raise
            time.sleep(15.0)

    ctx.on_cleanup(_cleanup)
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(9098)],
    )
    return sg_id


def _pick_kafka_version(ctx):
    # Standard brokers accept 3.9.x; 4.2.x runs on Express brokers only.
    kafka = ctx.client("kafka")
    status = {v["Version"]: v.get("Status") for v in kafka.list_kafka_versions().get("KafkaVersions", [])}
    if status.get("3.9.x") != "ACTIVE":
        raise AssertionError(f"Kafka 3.9.x is not ACTIVE in ListKafkaVersions: {sorted(status)}")
    return "3.9.x"


def _create_msk_cluster(ctx, name, subnet_ids, sg_id, *, num_brokers=None):
    """An IAM-authenticated cluster."""
    kafka = ctx.client("kafka")
    num_brokers = num_brokers or len(subnet_ids)
    broker_node_group_info = {
        "InstanceType": "kafka.m5.large",
        "ClientSubnets": subnet_ids,
        "SecurityGroups": [sg_id],
        "StorageInfo": {"EbsStorageInfo": {"VolumeSize": 1}},
    }
    resp = kafka.create_cluster(
        ClusterName=name,
        KafkaVersion=_pick_kafka_version(ctx),
        NumberOfBrokerNodes=num_brokers,
        BrokerNodeGroupInfo=broker_node_group_info,
        ClientAuthentication={"Sasl": {"Iam": {"Enabled": True}}},
        EncryptionInfo={"EncryptionInTransit": {"ClientBroker": "TLS", "InCluster": True}},
    )
    arn = resp["ClusterArn"]
    ctx.on_cleanup(lambda: _delete_cluster_and_wait(ctx, arn))
    _wait_cluster_state(ctx, arn, {"ACTIVE"}, timeout_s=1800, interval_s=20)
    return arn


def _delete_cluster_and_wait(ctx, arn):
    """Waits until the cluster is gone, so the security group delete after it can succeed."""
    from botocore.exceptions import ClientError

    kafka = ctx.client("kafka")
    try:
        kafka.delete_cluster(ClusterArn=arn)
    except ClientError as e:
        if e.response["Error"]["Code"] == "NotFoundException":
            return
        raise
    deadline = time.monotonic() + 1000
    while time.monotonic() < deadline:
        try:
            kafka.describe_cluster_v2(ClusterArn=arn)
        except ClientError as e:
            if e.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(20)
    raise AssertionError(f"cluster {arn} still present 1000s after DeleteCluster")


def _delete_topic_ignore(ctx, cluster_arn, topic_name):
    try:
        ctx.client("kafka").delete_topic(ClusterArn=cluster_arn, TopicName=topic_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _wait_cluster_state(ctx, arn, ok_states, *, timeout_s, interval_s):
    kafka = ctx.client("kafka")
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        info = kafka.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]
        last = info["State"]
        if last in ok_states:
            return info
        if last == "FAILED":
            raise AssertionError(f"cluster entered FAILED state while waiting for {ok_states}")
        time.sleep(interval_s)
    raise AssertionError(f"cluster did not reach {ok_states} within {timeout_s}s (last state={last})")


def _wait_topic_active(ctx, cluster_arn, topic_name, *, timeout_s=180, interval_s=5):
    kafka = ctx.client("kafka")
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        try:
            resp = kafka.describe_topic(ClusterArn=cluster_arn, TopicName=topic_name)
        except kafka.exceptions.NotFoundException:
            # The topic APIs "reflect data that updates approximately every minute"
            # (https://docs.aws.amazon.com/msk/1.0/apireference/clusters-clusterarn-topics.html).
            last = "NotFound"
            time.sleep(interval_s)
            continue
        last = resp["Status"]
        if last == "ACTIVE":
            return resp
        time.sleep(interval_s)
    raise AssertionError(f"topic {topic_name} never reached ACTIVE (last={last})")


# ===== SASL/IAM over OAUTHBEARER with the run's own credentials =====
# The token is built from the credentials of the run's kafka client, not from the process's ambient
# AWS credentials, so it authenticates as the account under test.
def _iam_token_provider(client):
    """An OAUTHBEARER token provider for MSK IAM: a SigV4-presigned kafka-cluster:Connect URL,
    base64url-encoded, signed with the credentials the run's own kafka client uses."""
    import base64

    from botocore.auth import SigV4QueryAuth
    from botocore.awsrequest import AWSRequest

    try:
        from kafka.net.sasl.oauth import AbstractTokenProvider
    except ImportError:  # kafka-python before 3.0
        from kafka.sasl.oauth import AbstractTokenProvider

    region = client.meta.region_name
    credentials = client._request_signer._credentials

    class _Provider(AbstractTokenProvider):
        def token(self):
            request = AWSRequest(
                method="GET", url=f"https://kafka.{region}.amazonaws.com/?Action=kafka-cluster%3AConnect"
            )
            SigV4QueryAuth(credentials.get_frozen_credentials(), "kafka-cluster", region, expires=900).add_auth(request)
            signed = request.url + "&User-Agent=sim2real-kafka-check"
            return base64.urlsafe_b64encode(signed.encode()).decode().rstrip("=")

    return _Provider()


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
