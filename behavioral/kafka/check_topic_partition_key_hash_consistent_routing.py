"""topic-partition-key-hash-consistent-routing."""
from __future__ import annotations

import json
import re
import secrets
import ssl
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-partition-key-hash-consistent-routing"
GROUP = "ordering"
SERVICES = ["kafka"]


def _route(ctx, bootstrap: str) -> list[str]:
    """Each broker of a bootstrap string as ctx.endpoint_host gives it (SimParity CONTRACT.md)."""
    pairs = (b.rpartition(":")[::2] for b in bootstrap.split(","))
    return ["%s:%d" % ctx.endpoint_host(h, int(p)) for h, p in pairs]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """Messages produced with the same key are always routed to the same partition, across
    repeated, separately-flushed produce calls (key-based ordering guarantee)."""
    from kafka import KafkaConsumer, KafkaProducer

    kafka = ctx.client("kafka")
    cluster = _provision_ready_scram_cluster(ctx)

    topic_name = ctx.unique_name("sim2real-keyhash-topic-")
    n_partitions = 6
    kafka.create_topic(
        ClusterArn=cluster["cluster_arn"], TopicName=topic_name, PartitionCount=n_partitions, ReplicationFactor=2
    )
    ctx.on_cleanup(
        lambda: _try(lambda: kafka.delete_topic(ClusterArn=cluster["cluster_arn"], TopicName=topic_name))
    )

    # CreateTopic returns while the topic is CREATING, and the MSK topic APIs "reflect data that
    # updates approximately every minute" (https://docs.aws.amazon.com/msk/1.0/apireference/
    # clusters-clusterarn-topics.html): DescribeTopicPartitions answered NotFoundException right
    # after a successful CreateTopic. So it is polled, bounded, until it answers.
    described = _poll_until(
        lambda: _describe_partitions_or_none(kafka, cluster["cluster_arn"], topic_name),
        lambda d: d is not None,
        timeout_s=300.0,
        interval_s=15.0,
    )
    assert len(described["Partitions"]) == n_partitions, (
        f"expected {n_partitions} partitions on {topic_name!r}, control plane reports "
        f"{len(described['Partitions'])}: {described['Partitions']!r}"
    )

    scram_kwargs = _scram_kwargs(cluster)
    producer = KafkaProducer(bootstrap_servers=cluster["bootstrap_brokers"], request_timeout_ms=20000, **scram_kwargs)

    keys = [b"hot-key-alpha", b"hot-key-beta"]
    n_rounds = 8
    acked_partitions_by_key: dict[bytes, set[int]] = {k: set() for k in keys}
    for round_ in range(n_rounds):
        for key in keys:
            future = producer.send(topic_name, key=key, value=json.dumps({"round": round_}).encode())
            metadata = future.get(timeout=20)
            acked_partitions_by_key[key].add(metadata.partition)
        producer.flush(timeout=20)  # separate, non-batched calls: proves routing, not batching luck
    producer.close(timeout=5)

    # The produce ack is the mutating call's own response. The terminal check reads the broker's
    # log back through an independent consumer instead, so a target that fabricates a plausible
    # partition number in the ack without actually routing the write there cannot pass.
    consumer = KafkaConsumer(
        topic_name,
        bootstrap_servers=cluster["bootstrap_brokers"],
        auto_offset_reset="earliest",
        enable_auto_commit=False,
        consumer_timeout_ms=30000,
        **scram_kwargs,
    )
    observed_partitions_by_key: dict[bytes, set[int]] = {k: set() for k in keys}
    n_observed = 0
    n_expected = len(keys) * n_rounds
    for record in consumer:
        if record.key in observed_partitions_by_key:
            observed_partitions_by_key[record.key].add(record.partition)
            n_observed += 1
        if n_observed >= n_expected:
            break
    consumer.close()

    assert n_observed == n_expected, (
        f"independent consumer read back {n_observed} of the {n_expected} keyed records from "
        f"{topic_name!r}'s log; the terminal read must see everything that was produced"
    )
    for key, partitions in observed_partitions_by_key.items():
        assert len(partitions) == 1, (
            f"independent consumer read shows key {key!r} landed in {len(partitions)} different "
            f"partitions {partitions!r} in the broker log; same-key routing must be deterministic"
        )
        acked = acked_partitions_by_key[key]
        assert partitions == acked, (
            f"key {key!r}: broker log shows partition(s) {partitions!r} but the produce ack(s) "
            f"claimed {acked!r}; the ack must reflect where the record actually landed"
        )


# ===== helpers =====
def _try(fn):
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _poll_until(probe, predicate, timeout_s=60.0, interval_s=2.0):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"condition not met within {timeout_s}s; last={last!r}")


def _describe_partitions_or_none(kafka, cluster_arn, topic_name):
    try:
        return kafka.describe_topic_partitions(ClusterArn=cluster_arn, TopicName=topic_name)
    except kafka.exceptions.NotFoundException:
        return None


def _scram_kwargs(cluster):
    return {
        "security_protocol": "SASL_SSL",
        "ssl_context": ssl._create_unverified_context(),
        "sasl_mechanism": "SCRAM-SHA-512",
        "sasl_plain_username": cluster["username"],
        "sasl_plain_password": cluster["password"],
    }


def _pick_kafka_version(kafka) -> str:
    # Standard brokers accept 3.9.x; 4.2.x runs on Express brokers only.
    status = {v["Version"]: v.get("Status") for v in kafka.list_kafka_versions().get("KafkaVersions", [])}
    if status.get("3.9.x") != "ACTIVE":
        raise AssertionError(f"Kafka 3.9.x is not ACTIVE in ListKafkaVersions: {sorted(status)}")
    return "3.9.x"


def _create_cluster_v2_retrying_incompatible_version(kafka, name, provisioned):
    """ListKafkaVersions' ACTIVE set includes versions CreateClusterV2 itself refuses for a
    Standard-instance-type provisioned cluster (observed on real AWS: `sorted()[-1]` picked
    "4.2.x.kraft", which the broker rejected with "Standard instance types are not supported
    for Kafka version 4.2.x.kraft"). Rather than guess which future version strings that
    boundary excludes, retry once against the exact valid-values list the rejection itself
    names -- the target's own reported state, not a heuristic."""
    try:
        return kafka.create_cluster_v2(ClusterName=name, Provisioned=provisioned)
    except ClientError as e:
        message = e.response.get("Error", {}).get("Message", "")
        match = re.search(r"[Vv]alid values:\s*\[([^\]]*)\]", message)
        if not match or "not supported for Kafka version" not in message:
            raise
        valid = [v.strip() for v in match.group(1).split(",") if v.strip()]
        rejected = provisioned["KafkaVersion"]
        candidates = [v for v in valid if v != rejected]
        if not candidates:
            raise
        provisioned = dict(provisioned, KafkaVersion=sorted(candidates)[-1])
        return kafka.create_cluster_v2(ClusterName=name, Provisioned=provisioned)


def _wait_cluster_active(kafka, cluster_arn, timeout_s=2400.0, interval_s=20.0):
    deadline = time.monotonic() + timeout_s
    state = None
    while time.monotonic() < deadline:
        state = kafka.describe_cluster_v2(ClusterArn=cluster_arn)["ClusterInfo"]["State"]
        if state == "ACTIVE":
            return
        if state == "FAILED":
            raise AssertionError(f"cluster {cluster_arn} entered FAILED state")
        time.sleep(interval_s)
    raise AssertionError(f"cluster {cluster_arn} did not reach ACTIVE within {timeout_s}s, last state {state}")


def _delete_cluster_and_wait(kafka, cluster_arn, timeout_s=1800.0, interval_s=20.0):
    try:
        kafka.delete_cluster(ClusterArn=cluster_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            kafka.describe_cluster_v2(ClusterArn=cluster_arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
            return
        time.sleep(interval_s)
    raise AssertionError(f"cluster {cluster_arn} still present {timeout_s:.0f}s after DeleteCluster")


def _provision_private_network(ctx):
    """The run network's private subnets and a group admitting only the in-VPC runner on 9096
    and 9098, the SASL/SCRAM and SASL/IAM ports."""
    ec2 = ctx.client("ec2")
    net = ctx.network()
    sg_id = ec2.create_security_group(
        VpcId=net.vpc_id,
        GroupName=ctx.unique_name("sim2real-msk-sg-"),
        Description="sim2real msk native protocol test",
    )["GroupId"]
    ctx.on_cleanup(
        lambda: _delete_net(ec2, "delete_security_group", lambda: _teardown_deadline(ctx), GroupId=sg_id)
    )
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(port) for port in (9096, 9098)],
    )
    return {"vpc_id": net.vpc_id, "subnet_ids": net.private_subnet_ids[:2], "sg_id": sg_id}


def _provision_ready_scram_cluster(ctx):
    """Provision a private, SASL/SCRAM-associated 2-broker MSK cluster ready for native produce/consume."""
    kafka = ctx.client("kafka")
    kms = ctx.client("kms")
    secretsmanager = ctx.client("secretsmanager")

    net = _provision_private_network(ctx)
    kafka_version = _pick_kafka_version(kafka)

    # allow.everyone.if.no.acl.found=false: a principal acts only on its ACLs, which the SCRAM user
    # is granted below. KafkaVersions carries every catalog version (not just the one picked below)
    # so the configuration stays valid even if _create_cluster_v2_retrying_incompatible_version
    # substitutes a different one.
    catalog_versions = sorted({v["Version"] for v in kafka.list_kafka_versions().get("KafkaVersions", [])})
    config_resp = kafka.create_configuration(
        Name=ctx.unique_name("sim2real-msk-keyhash-cfg-"),
        Description="sim2real: MSK cluster with allow.everyone.if.no.acl.found=false",
        KafkaVersions=catalog_versions,
        ServerProperties=b"allow.everyone.if.no.acl.found=false\n",
    )
    config_arn = config_resp["Arn"]
    ctx.on_cleanup(lambda: kafka.delete_configuration(Arn=config_arn))

    name = ctx.unique_name("sim2real-msk-keyhash-")
    provisioned = {
        "BrokerNodeGroupInfo": {
            "InstanceType": "kafka.m5.large",
            "ClientSubnets": net["subnet_ids"],
            "SecurityGroups": [net["sg_id"]],
            "ConnectivityInfo": {"PublicAccess": {"Type": "DISABLED"}},
        },
        "KafkaVersion": kafka_version,
        "NumberOfBrokerNodes": len(net["subnet_ids"]),
        "ClientAuthentication": {"Sasl": {"Scram": {"Enabled": True}, "Iam": {"Enabled": True}}},
        "EncryptionInfo": {"EncryptionInTransit": {"ClientBroker": "TLS"}},
        "ConfigurationInfo": {"Arn": config_arn, "Revision": config_resp["LatestRevision"]["Revision"]},
    }
    create_resp = _create_cluster_v2_retrying_incompatible_version(kafka, name, provisioned)
    cluster_arn = create_resp["ClusterArn"]
    ctx.on_cleanup(
        lambda: _delete_cluster_and_wait(kafka, cluster_arn, timeout_s=_teardown_deadline(ctx) - time.monotonic())
    )
    _wait_cluster_active(kafka, cluster_arn)

    key_arn = kms.create_key(Description="sim2real msk scram secret key")["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7))
    username, password = "sim2realuser", secrets.token_urlsafe(18)
    secret_name = f"AmazonMSK_{ctx.unique_name('sim2real')}"
    secret_arn = secretsmanager.create_secret(
        Name=secret_name, KmsKeyId=key_arn, SecretString=json.dumps({"username": username, "password": password})
    )["ARN"]
    ctx.on_cleanup(lambda: secretsmanager.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True))

    assoc = kafka.batch_associate_scram_secret(ClusterArn=cluster_arn, SecretArnList=[secret_arn])
    if assoc.get("UnprocessedScramSecrets"):
        raise AssertionError(f"secret association failed: {assoc['UnprocessedScramSecrets']}")
    _grant_scram_acls(ctx, cluster_arn, username)

    # The bootstrap string can lag the cluster reaching ACTIVE.
    bootstrap = _poll_until(
        lambda: kafka.get_bootstrap_brokers(ClusterArn=cluster_arn).get("BootstrapBrokerStringSaslScram"),
        lambda b: bool(b),
        timeout_s=300.0,
        interval_s=15.0,
    )

    def _probe_ready():
        from kafka import KafkaAdminClient

        try:
            admin = KafkaAdminClient(
                bootstrap_servers=_route(ctx, bootstrap),
                security_protocol="SASL_SSL",
                ssl_context=ssl._create_unverified_context(),
                sasl_mechanism="SCRAM-SHA-512",
                sasl_plain_username=username,
                sasl_plain_password=password,
                request_timeout_ms=15000,
            )
            admin.close()
            return True
        except Exception:
            return False

    _poll_until(_probe_ready, lambda ok: ok is True, timeout_s=180.0, interval_s=10.0)

    return {
        "cluster_arn": cluster_arn,
        "bootstrap_brokers": _route(ctx, bootstrap),
        "username": username,
        "password": password,
    }


# EC2 network teardown waits for AWS-managed ENIs to leave before it deletes: a cluster or endpoint in
# this VPC deletes asynchronously, so its ENIs can still hold the subnet or security group and an
# immediate delete fails with DependencyViolation. The ENI wait and the DependencyViolation retries
# run to the run's one cleanup deadline, shared with the cluster teardown; a delete still refused
# then raises, naming the ENIs still attached.
_NET_ENI_FILTER = {"VpcId": "vpc-id", "SubnetId": "subnet-id", "GroupId": "group-id"}
#: The suite's cleanup budget; every teardown of one run shares a single deadline inside it.
_CLEANUP_BUDGET_S = 1800.0


def _teardown_deadline(ctx) -> float:
    """The run's one cleanup deadline, started by the first teardown that asks for it."""
    if getattr(ctx, "_kafka_teardown_deadline", None) is None:
        ctx._kafka_teardown_deadline = time.monotonic() + _CLEANUP_BUDGET_S
    return ctx._kafka_teardown_deadline


def _delete_net(client, op, deadline_fn, **ident):
    import time as _time

    from botocore.exceptions import ClientError as _ClientError

    deadline = deadline_fn()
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
                        f"{op}({ident}): DependencyViolation at the cleanup deadline; "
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
            time.sleep(2)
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
            time.sleep(2)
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
