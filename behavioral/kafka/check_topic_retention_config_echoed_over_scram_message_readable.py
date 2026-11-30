"""topic-retention-config-echoed-over-scram-message-readable."""
from __future__ import annotations

import base64
import json
import secrets
import ssl
import time

from behavioral_harness import tags

CHECK = "topic-retention-config-echoed-over-scram-message-readable"
GROUP = "visibility-timeout-ttl"
SERVICES = ["kafka"]

_TOPIC_CONFIGS = {
    "retention.ms": "5000",
    "segment.bytes": "1048576",
    "segment.ms": "1000",
    "cleanup.policy": "delete",
    "file.delete.delay.ms": "0",
}


def _route(ctx, bootstrap: str) -> list[str]:
    """Each broker of a bootstrap string as ctx.endpoint_host gives it (SimParity CONTRACT.md)."""
    pairs = (b.rpartition(":")[::2] for b in bootstrap.split(","))
    return ["%s:%d" % ctx.endpoint_host(h, int(p)) for h, p in pairs]


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:representation", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A topic created with retention.ms=5000 and segment.ms=1000 echoes both from DescribeTopic and
    from a SASL/SCRAM client's DescribeConfigs, and a message produced to it is readable at once
    from the earliest offset.

    Reference: https://docs.aws.amazon.com/msk/1.0/apireference/clusters-clusterarn-topics-topicname.html
    """
    import kafka as kafka_client  # noqa: F401  (kafka-python; a missing one raises ImportError here)

    kafka = ctx.client("kafka")
    username, password = "sim2real-user", secrets.token_urlsafe(18)

    version = _pick_kafka_version(ctx)
    cluster_arn = _create_scram_cluster(ctx, "sim2real-ttl", version=version)
    _associate_scram_user(ctx, cluster_arn, "ttl", username, password)
    _grant_scram_acls(ctx, cluster_arn, username)

    topic_name = ctx.unique_name("sim2real-ttl-topic-")
    # `Configs` is BASE64 of a JSON object of string values (kafka model: "Topic
    # configurations encoded as a Base64 string").
    kafka.create_topic(
        ClusterArn=cluster_arn,
        TopicName=topic_name,
        PartitionCount=1,
        ReplicationFactor=2,
        Configs=base64.b64encode(json.dumps(_TOPIC_CONFIGS).encode()).decode("ascii"),
    )
    ctx.on_cleanup(lambda: _delete_topic(ctx, cluster_arn, topic_name))
    described = _wait_topic_active(ctx, cluster_arn, topic_name)
    echoed = json.loads(base64.b64decode(described["Configs"]).decode("utf-8"))
    mismatched = {k: echoed.get(k) for k, v in _TOPIC_CONFIGS.items() if echoed.get(k) != v}
    assert not mismatched, (
        f"DescribeTopic Configs must echo every config CreateTopic set {_TOPIC_CONFIGS!r}; "
        f"these differ: {mismatched!r} (full {echoed!r})"
    )

    bootstrap = _bootstrap_servers(ctx, cluster_arn)

    old_message = "message-under-short-retention"
    # A producer built with a fixed api_version connects lazily, so its first flush can time out
    # while the just-associated credential is still propagating ("Changes to your secret
    # take up to 10 minutes to propagate",
    # https://docs.aws.amazon.com/msk/latest/developerguide/msk-password-users.html). The
    # credential is proven usable first.
    _wait_scram_ready(bootstrap, username, password, timeout_s=900.0)
    producer = _connect_producer_with_retry(bootstrap, username, password, timeout_s=180.0)
    try:
        producer.send(topic_name, old_message.encode("utf-8"))
        producer.flush(timeout=30)
    finally:
        producer.close()

    initial = _consume_from_earliest(ctx, bootstrap, username, password, topic_name)
    assert old_message in initial, f"produced message not visible immediately after send: {initial}"

    topic_cfg = _describe_topic_configs(bootstrap, username, password, topic_name)
    for key in ("retention.ms", "segment.ms", "cleanup.policy"):
        assert topic_cfg.get(key) == _TOPIC_CONFIGS[key], (
            f"the broker's DescribeConfigs reports {key}={topic_cfg.get(key)!r} for the topic, "
            f"expected {_TOPIC_CONFIGS[key]!r}")


def _describe_topic_configs(bootstrap, username: str, password: str, topic_name: str) -> dict:
    """{config name: value} the brokers report for the topic over SASL/SCRAM (config_filter
    "all", so a value equal to the Apache default is still reported)."""
    from kafka.admin import ConfigResource, ConfigResourceType, KafkaAdminClient

    admin = KafkaAdminClient(
        bootstrap_servers=bootstrap,
        security_protocol="SASL_SSL",
        ssl_context=ssl._create_unverified_context(),
        sasl_mechanism="SCRAM-SHA-512",
        sasl_plain_username=username,
        sasl_plain_password=password,
        request_timeout_ms=30000,
    )
    try:
        raw = admin.describe_configs(
            [ConfigResource(ConfigResourceType.TOPIC, topic_name)], config_filter="all")
    finally:
        admin.close()
    entries = ((raw or {}).get("topic") or {}).get(topic_name) if isinstance(raw, dict) else None
    assert isinstance(entries, dict) and entries, (
        f"describe_configs returned no topic entry for {topic_name!r}: {raw!r}")
    return {k: (v.get("value") if isinstance(v, dict) else v) for k, v in entries.items()}


def _delete_topic(ctx, cluster_arn, topic_name):
    from botocore.exceptions import ClientError

    try:
        ctx.client("kafka").delete_topic(ClusterArn=cluster_arn, TopicName=topic_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _pick_kafka_version(ctx) -> str:
    # Standard brokers accept 3.9.x; 4.2.x runs on Express brokers only.
    kafka = ctx.client("kafka")
    status = {v["Version"]: v.get("Status") for v in kafka.list_kafka_versions().get("KafkaVersions", [])}
    if status.get("3.9.x") != "ACTIVE":
        raise AssertionError(f"Kafka 3.9.x is not ACTIVE in ListKafkaVersions: {sorted(status)}")
    return "3.9.x"


def _create_runner_security_group(ctx, vpc_id: str, name: str) -> str:
    """A group admitting only the in-VPC runner on 9096 and 9098, the SASL/SCRAM and SASL/IAM ports."""
    ec2 = ctx.client("ec2")
    sg_id = ec2.create_security_group(
        GroupName=name,
        Description="sim2real kafka behavioral check",
        VpcId=vpc_id,
        TagSpecifications=[
            {"ResourceType": "security-group", "Tags": [{"Key": "sim2real-check", "Value": CHECK}]}
        ],
    )["GroupId"]

    def _cleanup():
        # Runs after the cluster delete has waited; broker ENIs can still hold the group briefly.
        from botocore.exceptions import ClientError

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
        IpPermissions=[ctx.private_ingress(port) for port in (9096, 9098)],
    )
    return sg_id


def _wait_cluster_active(ctx, cluster_arn: str, timeout_s: float = 3000.0, interval_s: float = 30.0):
    # A two-broker kafka.m5.large cluster was measured past 1800 s in CREATING on real AWS.
    kafka = ctx.client("kafka")
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        info = kafka.describe_cluster_v2(ClusterArn=cluster_arn)["ClusterInfo"]
        state = info.get("State")
        if state == "ACTIVE":
            return info
        if state == "FAILED":
            raise AssertionError(f"cluster {cluster_arn} entered FAILED state: {info}")
        time.sleep(interval_s)
    raise AssertionError(f"cluster {cluster_arn} did not reach ACTIVE within {timeout_s}s")


def _wait_topic_active(ctx, cluster_arn: str, topic_name: str, timeout_s: float = 180.0, interval_s: float = 5.0):
    kafka = ctx.client("kafka")
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        try:
            last = kafka.describe_topic(ClusterArn=cluster_arn, TopicName=topic_name)
        except Exception:
            last = None
        if last and last.get("Status") == "ACTIVE":
            return last
        time.sleep(interval_s)
    raise AssertionError(f"topic {topic_name} did not reach ACTIVE within {timeout_s}s (last: {last})")




def _create_scram_cluster(ctx, name_prefix: str, version: str) -> str:
    kafka = ctx.client("kafka")
    net = ctx.network()
    vpc_id, subnets = net.vpc_id, net.private_subnet_ids[:2]
    sg_id = _create_runner_security_group(ctx, vpc_id, ctx.unique_name(f"{name_prefix}-sg-"))

    # With no ACL found, the SCRAM principal is denied; _grant_scram_acls grants it explicitly.
    config = kafka.create_configuration(
        Name=ctx.unique_name(f"{name_prefix}-cfg-"),
        KafkaVersions=[version],
        ServerProperties=b"allow.everyone.if.no.acl.found=false\n",
    )
    config_arn = config["Arn"]
    ctx.on_cleanup(lambda: kafka.delete_configuration(Arn=config_arn))
    _safe(lambda: kafka.tag_resource(ResourceArn=config_arn, Tags={"sim2real-check": CHECK}))

    cluster_name = ctx.unique_name(f"{name_prefix}-")
    cluster_arn = kafka.create_cluster(
        ClusterName=cluster_name,
        KafkaVersion=version,
        NumberOfBrokerNodes=2,
        ClientAuthentication={"Sasl": {"Scram": {"Enabled": True}, "Iam": {"Enabled": True}}},
        EncryptionInfo={"EncryptionInTransit": {"ClientBroker": "TLS", "InCluster": True}},
        ConfigurationInfo={"Arn": config_arn, "Revision": config["LatestRevision"]["Revision"]},
        BrokerNodeGroupInfo={
            "InstanceType": "kafka.m5.large",
            "ClientSubnets": subnets,
            "SecurityGroups": [sg_id],
            "ConnectivityInfo": {"PublicAccess": {"Type": "DISABLED"}},
        },
        Tags={"sim2real-check": CHECK},
    )["ClusterArn"]

    def _cleanup():
        # DeleteCluster refuses a cluster that is CREATING or UPDATING, so wait for ACTIVE or
        # FAILED first; then wait until the cluster is gone, so the security group delete after
        # it can succeed.
        settle_deadline = time.monotonic() + 600.0
        while True:
            try:
                state = kafka.describe_cluster_v2(ClusterArn=cluster_arn)["ClusterInfo"]["State"]
                if state == "DELETING":
                    break
                if state in ("ACTIVE", "FAILED"):
                    kafka.delete_cluster(ClusterArn=cluster_arn)
                    break
            except kafka.exceptions.NotFoundException:
                return
            if time.monotonic() >= settle_deadline:
                raise AssertionError(f"cluster {cluster_arn} still {state} after 600s; it cannot be deleted")
            time.sleep(20.0)
        deadline = time.monotonic() + 1000.0
        while time.monotonic() < deadline:
            try:
                kafka.describe_cluster_v2(ClusterArn=cluster_arn)
            except kafka.exceptions.NotFoundException:
                return
            time.sleep(20.0)
        raise AssertionError(f"cluster {cluster_arn} still present 1000s after DeleteCluster")

    ctx.on_cleanup(_cleanup)
    _wait_cluster_active(ctx, cluster_arn)
    return cluster_arn


def _associate_scram_user(ctx, cluster_arn: str, tag: str, username: str, password: str) -> str:
    kafka = ctx.client("kafka")
    kms = ctx.client("kms")
    sm = ctx.client("secretsmanager")

    key_id = kms.create_key(
        Description="sim2real kafka scram secret key",
        Tags=[{"TagKey": "sim2real-check", "TagValue": CHECK}],
    )["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7))

    secret_name = f"AmazonMSK_{ctx.unique_name(tag)}"
    secret_arn = sm.create_secret(
        Name=secret_name,
        KmsKeyId=key_id,
        SecretString=json.dumps({"username": username, "password": password}),
        Tags=[{"Key": "sim2real-check", "Value": CHECK}],
    )["ARN"]
    ctx.on_cleanup(lambda: sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True))

    kafka.batch_associate_scram_secret(ClusterArn=cluster_arn, SecretArnList=[secret_arn])
    return secret_arn


def _safe(fn) -> None:
    try:
        fn()
    except Exception:
        pass


def _bootstrap_servers(ctx, cluster_arn: str) -> list[str]:
    kafka = ctx.client("kafka")
    brokers = kafka.get_bootstrap_brokers(ClusterArn=cluster_arn)
    bootstrap = brokers.get("BootstrapBrokerStringSaslScram")
    if not bootstrap:
        raise AssertionError("cluster did not return a SASL/SCRAM bootstrap broker string")
    return _route(ctx, bootstrap)


def _connect_producer_with_retry(bootstrap, username: str, password: str, timeout_s: float = 180.0, interval_s: float = 10.0):
    from kafka import KafkaProducer

    deadline = time.monotonic() + timeout_s
    last_exc: Exception | None = None
    while time.monotonic() < deadline:
        try:
            producer = KafkaProducer(
                bootstrap_servers=bootstrap,
                security_protocol="SASL_SSL",
                ssl_context=ssl._create_unverified_context(),
                sasl_mechanism="SCRAM-SHA-512",
                sasl_plain_username=username,
                sasl_plain_password=password,
                api_version=(2, 8, 1),
                request_timeout_ms=20000,
            )
            return producer
        except Exception as exc:  # broker-side SCRAM secret propagation can lag briefly
            last_exc = exc
            time.sleep(interval_s)
    raise AssertionError(f"could not connect a SASL/SCRAM producer within {timeout_s}s: {last_exc}")


def _wait_scram_ready(bootstrap, username: str, password: str, timeout_s: float, interval_s: float = 20.0) -> None:
    """Every broker accepts the credential: a fresh admin client bootstrapped from that broker
    alone (which completes SASL/SCRAM with it) lists topics (bounded). The credential reaches the
    brokers one by one, and a broker that does not hold it yet closed a produce's connection
    ("socket disconnected"). Each broker gets its own window because each
    receives the credential on its own; the check's run budget bounds the total. Bootstrapping
    from one broker alone is the SASL/SCRAM exchange with it, so only a closed connection is
    retried: any other list_topics failure is not credential lag and fails the check."""
    for broker in bootstrap:
        _wait_scram_ready_on(broker, username, password, timeout_s, interval_s)


def _wait_scram_ready_on(broker, username: str, password: str, timeout_s: float, interval_s: float) -> None:
    from kafka import KafkaAdminClient
    from kafka.errors import KafkaConnectionError

    deadline = time.monotonic() + timeout_s
    last_exc: Exception | None = None
    while time.monotonic() < deadline:
        try:
            admin = KafkaAdminClient(
                bootstrap_servers=[broker],
                security_protocol="SASL_SSL",
                ssl_context=ssl._create_unverified_context(),
                sasl_mechanism="SCRAM-SHA-512",
                sasl_plain_username=username,
                sasl_plain_password=password,
                request_timeout_ms=15000,
            )
        except Exception as exc:
            last_exc = exc
            time.sleep(interval_s)
            continue
        try:
            admin.list_topics()
            return
        except KafkaConnectionError as exc:
            # The client connects lazily, so a broker that does not hold the credential yet
            # closes the connection here ("socket disconnected") rather than in the constructor.
            last_exc = exc
        finally:
            admin.close()
        time.sleep(interval_s)
    raise AssertionError(f"SASL/SCRAM credential for {username!r} not usable on {broker} within {timeout_s}s: {last_exc!r}")


def _consume_from_earliest(ctx, bootstrap, username: str, password: str, topic_name: str, timeout_s: float = 30.0):
    from kafka import KafkaConsumer

    consumer = KafkaConsumer(
        topic_name,
        bootstrap_servers=bootstrap,
        security_protocol="SASL_SSL",
        ssl_context=ssl._create_unverified_context(),
        sasl_mechanism="SCRAM-SHA-512",
        sasl_plain_username=username,
        sasl_plain_password=password,
        api_version=(2, 8, 1),
        auto_offset_reset="earliest",
        enable_auto_commit=False,
        group_id=ctx.unique_name("grp-"),
        consumer_timeout_ms=int(timeout_s * 1000),
    )
    values = []
    try:
        for record in consumer:
            values.append(record.value.decode("utf-8"))
    finally:
        consumer.close()
    return values




# ===== Kafka ACLs for the SCRAM user, granted over the SASL/IAM listener =====
# The cluster's configuration (allow.everyone.if.no.acl.found=false) leaves the SCRAM user with
# no grant: its produce fails with TopicAuthorizationFailed and its consume with
# GroupAuthorizationFailed, and MSK has no control-plane API for Kafka
# ACLs. The cluster therefore also turns on IAM access control, and the run's own IAM identity,
# authorized by IAM rather than by ACLs, grants the ACLs through the Kafka CreateAcls API on the
# SASL/IAM port 9098 ("You can invoke Apache Kafka ACL APIs for an MSK cluster that uses IAM
# access control", https://docs.aws.amazon.com/msk/latest/developerguide/iam-access-control.html).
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


def _grant_scram_acls(ctx, cluster_arn: str, username: str, timeout_s: float = 300.0) -> None:
    """ALLOW ALL on every topic and every consumer group for User:<username>."""
    import ssl as _ssl

    from kafka.admin import (
        ACL,
        ACLOperation,
        ACLPermissionType,
        ACLResourcePatternType,
        KafkaAdminClient,
        ResourcePattern,
        ResourceType,
    )

    kafka = ctx.client("kafka")
    deadline = time.monotonic() + timeout_s
    bootstrap = None
    while not bootstrap and time.monotonic() < deadline:
        bootstrap = kafka.get_bootstrap_brokers(ClusterArn=cluster_arn).get("BootstrapBrokerStringSaslIam")
        if not bootstrap:
            time.sleep(2.0)
    if not bootstrap:
        raise AssertionError("cluster returned no SASL/IAM bootstrap broker string")
    pairs = (b.rpartition(":")[::2] for b in bootstrap.split(","))
    brokers = ["%s:%d" % ctx.endpoint_host(h, int(p)) for h, p in pairs]
    acls = [
        ACL(
            principal=f"User:{username}",
            host="*",
            operation=ACLOperation.ALL,
            permission_type=ACLPermissionType.ALLOW,
            resource_pattern=ResourcePattern(resource_type, "*", ACLResourcePatternType.LITERAL),
        )
        for resource_type in (ResourceType.TOPIC, ResourceType.GROUP)
    ]
    last_exc = None
    while time.monotonic() < deadline:
        try:
            admin = KafkaAdminClient(
                bootstrap_servers=brokers,
                security_protocol="SASL_SSL",
                ssl_context=_ssl._create_unverified_context(),
                sasl_mechanism="OAUTHBEARER",
                sasl_oauth_token_provider=_iam_token_provider(kafka),
                request_timeout_ms=30000,
            )
        except Exception as exc:  # the IAM listener can lag the cluster reaching ACTIVE
            last_exc = exc
            time.sleep(2.0)
            continue
        try:
            result = admin.create_acls(acls)
        finally:
            admin.close()
        assert not result["failed"], f"CreateAcls for User:{username} failed: {result['failed']}"
        return
    raise AssertionError(f"could not reach the SASL/IAM listener within {timeout_s}s: {last_exc!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
