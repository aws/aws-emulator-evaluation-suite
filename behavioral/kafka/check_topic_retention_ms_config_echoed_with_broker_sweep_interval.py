"""topic-retention-ms-config-echoed-with-broker-sweep-interval."""
from __future__ import annotations

import base64
import json
import ssl
import time

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "topic-retention-ms-config-echoed-with-broker-sweep-interval"
GROUP = "visibility-timeout-ttl"
SERVICES = ["kafka"]

_TOPIC_CONFIGS = {
    "retention.ms": "30000",
    "segment.bytes": "1048576",
    "segment.ms": "30000",
    "cleanup.policy": "delete",
    "file.delete.delay.ms": "0",
}
# Apache Kafka's default for log.retention.check.interval.ms, which MSK keeps for every property
# its default configuration does not list.
_SWEEP_INTERVAL_MS = "300000"


def _route(ctx, bootstrap: str) -> list[str]:
    """Each broker of a bootstrap string as ctx.endpoint_host gives it (SimParity CONTRACT.md)."""
    pairs = (b.rpartition(":")[::2] for b in bootstrap.split(","))
    return ["%s:%d" % ctx.endpoint_host(h, int(p)) for h, p in pairs]


@tags("axis:happy-path", "cap:c1", "cap:c4", "concern:data-plane", "concern:representation", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A topic created with retention.ms=30000 echoes its configs from DescribeTopic and from the
    broker's DescribeConfigs, its five records sit at offsets 0-4, and every broker reports the
    retention sweep interval log.retention.check.interval.ms=300000.

    Reference: https://docs.aws.amazon.com/msk/latest/developerguide/msk-default-configuration.html
    """
    from kafka import KafkaConsumer, KafkaProducer, TopicPartition
    from kafka.admin import ConfigResource, ConfigResourceType, KafkaAdminClient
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
    # with "The provided configurations are invalid".
    kafka.create_topic(
        ClusterArn=cluster_arn,
        TopicName=topic_name,
        PartitionCount=1,
        ReplicationFactor=1,
        Configs=base64.b64encode(json.dumps(_TOPIC_CONFIGS).encode()).decode(),
    )
    ctx.on_cleanup(lambda: _delete_topic_ignore(ctx, cluster_arn, topic_name))
    described = _wait_topic_active(ctx, cluster_arn, topic_name)

    # DescribeTopic returns the topic's configs as the same base64 JSON object CreateTopic takes.
    echoed = json.loads(base64.b64decode(described["Configs"]).decode("utf-8"))
    mismatched = {k: echoed.get(k) for k, v in _TOPIC_CONFIGS.items() if echoed.get(k) != v}
    assert not mismatched, (
        f"DescribeTopic Configs must echo every config CreateTopic set {_TOPIC_CONFIGS!r}; "
        f"these differ: {mismatched!r} (full {echoed!r})"
    )

    bootstrap = None
    deadline = time.monotonic() + 300.0
    while not bootstrap and time.monotonic() < deadline:
        bootstrap = kafka.get_bootstrap_brokers(ClusterArn=cluster_arn).get("BootstrapBrokerStringSaslIam")
        if not bootstrap:
            time.sleep(2)  # the bootstrap string can lag the cluster reaching ACTIVE
    assert bootstrap, "cluster returned no SASL/IAM bootstrap broker string"
    brokers = _route(ctx, bootstrap)
    auth = {
        "bootstrap_servers": brokers,
        "security_protocol": "SASL_SSL",
        "ssl_context": ssl._create_unverified_context(),
        "sasl_mechanism": "OAUTHBEARER",
        "sasl_oauth_token_provider": _iam_token_provider(kafka),
    }

    producer = KafkaProducer(api_version=(2, 8, 1), request_timeout_ms=30000, **auth)
    try:
        offsets = [producer.send(topic_name, value=f"old-{i}".encode()).get(timeout=30).offset
                   for i in range(5)]
        producer.flush()
    finally:
        producer.close(timeout=10)
    assert offsets == [0, 1, 2, 3, 4], f"the five records must land at offsets 0-4, got {offsets!r}"

    # No record is older than retention.ms yet, so the partition still starts at offset 0.
    partition = TopicPartition(topic_name, 0)
    consumer = KafkaConsumer(api_version=(2, 8, 1), **auth)
    try:
        span = (consumer.beginning_offsets([partition])[partition],
                consumer.end_offsets([partition])[partition])
    finally:
        consumer.close()
    assert span == (0, 5), f"the partition must span offsets [0, 5) right after the produce, got {span!r}"

    broker_ids = sorted(
        str(int(n["BrokerNodeInfo"]["BrokerId"]))
        for n in kafka.list_nodes(ClusterArn=cluster_arn)["NodeInfoList"] if n.get("BrokerNodeInfo"))
    assert len(broker_ids) == len(subnet_ids), (
        f"ListNodes must report one broker per client subnet ({len(subnet_ids)}), got {broker_ids!r}")

    admin = KafkaAdminClient(request_timeout_ms=30000, **auth)
    try:
        topic_cfg = _configs(admin.describe_configs(
            [ConfigResource(ConfigResourceType.TOPIC, topic_name)], config_filter="all"),
            "topic", topic_name)
        broker_cfgs = {bid: _configs(admin.describe_configs(
            [ConfigResource(ConfigResourceType.BROKER, bid)], config_filter="all"), "broker", bid)
            for bid in broker_ids}
    finally:
        admin.close()
    for key in ("retention.ms", "segment.ms", "cleanup.policy"):
        assert topic_cfg.get(key) == _TOPIC_CONFIGS[key], (
            f"the broker's DescribeConfigs reports {key}={topic_cfg.get(key)!r} for the topic, "
            f"expected {_TOPIC_CONFIGS[key]!r}")
    for bid, cfg in broker_cfgs.items():
        assert cfg.get("log.retention.check.interval.ms") == _SWEEP_INTERVAL_MS, (
            f"broker {bid} reports log.retention.check.interval.ms="
            f"{cfg.get('log.retention.check.interval.ms')!r}, expected {_SWEEP_INTERVAL_MS!r}")


def _configs(raw, kind: str, name: str) -> dict:
    """{config name: value} for one resource of a kafka-python describe_configs result, keyed by
    resource kind ("topic", "broker") and then resource name."""
    entries = ((raw or {}).get(kind) or {}).get(name) if isinstance(raw, dict) else None
    assert isinstance(entries, dict) and entries, (
        f"describe_configs returned no {kind} entry for {name!r}: {raw!r}")
    return {k: (v.get("value") if isinstance(v, dict) else v) for k, v in entries.items()}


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
    # A two-broker kafka.m5.large cluster can stay CREATING past 1800 s on real AWS.
    _wait_cluster_state(ctx, arn, {"ACTIVE"}, timeout_s=3000, interval_s=20)
    return arn


def _delete_cluster_and_wait(ctx, arn, *, settle_timeout_s=600.0, gone_timeout_s=1000.0):
    """DeleteCluster refuses a cluster that is CREATING or UPDATING, so wait for ACTIVE or FAILED
    first; then wait until the cluster is gone, so the security group delete after it can
    succeed."""
    from botocore.exceptions import ClientError

    kafka = ctx.client("kafka")
    deadline = time.monotonic() + settle_timeout_s
    while True:
        try:
            state = kafka.describe_cluster_v2(ClusterArn=arn)["ClusterInfo"]["State"]
            if state == "DELETING":
                break
            if state in ("ACTIVE", "FAILED"):
                kafka.delete_cluster(ClusterArn=arn)
                break
        except ClientError as e:
            if e.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"cluster {arn} still {state} after {settle_timeout_s:.0f}s; it cannot be deleted")
        time.sleep(20)
    deadline = time.monotonic() + gone_timeout_s
    while time.monotonic() < deadline:
        try:
            kafka.describe_cluster_v2(ClusterArn=arn)
        except ClientError as e:
            if e.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(20)
    raise AssertionError(f"cluster {arn} still present {gone_timeout_s:.0f}s after DeleteCluster")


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
