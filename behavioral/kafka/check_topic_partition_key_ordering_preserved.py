"""topic-partition-key-ordering-preserved."""
from __future__ import annotations

import json
import secrets
import ssl
import string
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "topic-partition-key-ordering-preserved"
GROUP = "ordering"
SERVICES = ["kafka"]


def _route(ctx, bootstrap: str) -> list[str]:
    """Each broker of a bootstrap string as ctx.endpoint_host gives it (SimParity CONTRACT.md)."""
    pairs = (b.rpartition(":")[::2] for b in bootstrap.split(","))
    return ["%s:%d" % ctx.endpoint_host(h, int(p)) for h, p in pairs]


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:representation", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """Twenty messages produced with one key to a 3-partition topic all land on a single partition and are
    consumed back from it in exactly the order they were produced, over the native Kafka protocol."""
    from kafka import KafkaConsumer, KafkaProducer
    no_brokers_errors = _connect_error_classes()

    kafka = ctx.client("kafka")
    kms = ctx.client("kms")
    secretsmanager = ctx.client("secretsmanager")

    key_id = kms.create_key(
        Description="sim2real-behav-msk-order",
        Tags=[{"TagKey": "sim2real", "TagValue": "kafka-behavioral"}],
    )["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7))

    username, password = "sim2realuser", _random_password()
    secret_arn = _create_scram_secret(ctx, secretsmanager, key_id, username, password)

    net = _provision_private_network(ctx)
    cluster_arn = _create_scram_cluster(ctx, net["subnet_ids"], net["sg_id"])

    assoc = kafka.batch_associate_scram_secret(ClusterArn=cluster_arn, SecretArnList=[secret_arn])
    assert assoc.get("UnprocessedScramSecrets", []) == [], assoc["UnprocessedScramSecrets"]
    _grant_scram_acls(ctx, cluster_arn, username)

    topic_name = ctx.unique_name("sim2real-order-")
    kafka.create_topic(ClusterArn=cluster_arn, TopicName=topic_name, PartitionCount=3, ReplicationFactor=2)
    ctx.on_cleanup(lambda: _delete_topic(ctx, cluster_arn, topic_name))
    _wait_topic_status(ctx, cluster_arn, topic_name, {"ACTIVE"}, timeout_s=300)

    brokers = kafka.get_bootstrap_brokers(ClusterArn=cluster_arn)
    broker_string = brokers.get("BootstrapBrokerStringSaslScram")
    if not broker_string:
        raise AssertionError("cluster did not return a SASL/SCRAM bootstrap broker string")
    bootstrap_servers = _route(ctx, broker_string)

    key = b"sim2real-ordering-key"
    messages = [f"msg-{i}".encode() for i in range(20)]

    producer = _connect_producer_with_retry(
        KafkaProducer, no_brokers_errors, bootstrap_servers, username, password
    )

    try:
        partitions_used = set()
        for msg in messages:
            fut = producer.send(topic_name, key=key, value=msg)
            record_metadata = fut.get(timeout=30)
            partitions_used.add(record_metadata.partition)
        producer.flush()
    finally:
        producer.close()

    assert len(partitions_used) == 1, (
        f"expected all same-key messages to land on a single partition, got {partitions_used}"
    )
    partition = next(iter(partitions_used))

    consumer = KafkaConsumer(
        bootstrap_servers=bootstrap_servers,
        security_protocol="SASL_SSL",
        ssl_context=ssl._create_unverified_context(),
        sasl_mechanism="SCRAM-SHA-512",
        sasl_plain_username=username,
        sasl_plain_password=password,
        auto_offset_reset="earliest",
        enable_auto_commit=False,
        consumer_timeout_ms=30000,
    )
    try:
        from kafka import TopicPartition
        tp = TopicPartition(topic_name, partition)
        consumer.assign([tp])
        consumer.seek_to_beginning(tp)
        received = []
        deadline = time.monotonic() + 60.0
        while len(received) < len(messages) and time.monotonic() < deadline:
            for record in consumer.poll(timeout_ms=2000).get(tp, []):
                received.append(record.value)
    finally:
        consumer.close()

    assert received == messages, (
        f"same-key messages were not consumed back in production order: {received} != {messages}"
    )


def _connect_error_classes() -> tuple:
    """The connection-refused errors kafka-python actually raises, resolved by NAME rather than
    imported directly.

    `NoBrokersAvailable` -- the class every kafka-python 2.x example catches -- does not exist in
    kafka-python 3.x, so a hard `from kafka.errors import NoBrokersAvailable` raises ImportError
    there. getattr keeps a version rename from being fatal.
    """
    import kafka.errors as ke

    wanted = ("NoBrokersAvailable", "KafkaConnectionError", "MetadataEmptyBrokerList", "NodeNotReadyError")
    found = tuple(getattr(ke, n) for n in wanted if hasattr(ke, n))
    if not found:
        raise AssertionError(f"kafka.errors exposes none of {wanted!r} in this kafka-python version")
    return found + (OSError,)


def _connect_producer_with_retry(
    kafka_producer_cls, retryable_errors, bootstrap_servers, username, password,
    timeout_s: float = 180.0, interval_s: float = 10.0,
):
    """A freshly associated SCRAM secret can lag broker-side propagation by tens of seconds, so a
    single connect attempt right after batch_associate_scram_secret returns is a flake, not a
    verdict about reachability."""
    deadline = time.monotonic() + timeout_s
    last_exc: Exception | None = None
    while time.monotonic() < deadline:
        try:
            return kafka_producer_cls(
                bootstrap_servers=bootstrap_servers,
                security_protocol="SASL_SSL",
                ssl_context=ssl._create_unverified_context(),
                sasl_mechanism="SCRAM-SHA-512",
                sasl_plain_username=username,
                sasl_plain_password=password,
                request_timeout_ms=30000,
            )
        except retryable_errors as exc:
            last_exc = exc
            time.sleep(interval_s)
    raise AssertionError(
        f"could not reach the cluster's bootstrap brokers within {timeout_s}s: {last_exc}"
    )


def _random_password(n: int = 32) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(n))


def _create_scram_secret(ctx, secretsmanager, key_id: str, username: str, password: str) -> str:
    name = ctx.unique_name("AmazonMSK_sim2real_")
    resp = secretsmanager.create_secret(
        Name=name, KmsKeyId=key_id, SecretString=json.dumps({"username": username, "password": password})
    )
    arn = resp["ARN"]
    ctx.on_cleanup(lambda: secretsmanager.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True))
    return arn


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


def _pick_kafka_version(kafka) -> str:
    # Standard brokers accept 3.9.x; 4.2.x runs on Express brokers only.
    status = {v["Version"]: v.get("Status") for v in kafka.list_kafka_versions().get("KafkaVersions", [])}
    if status.get("3.9.x") != "ACTIVE":
        raise AssertionError(f"Kafka 3.9.x is not ACTIVE in ListKafkaVersions: {sorted(status)}")
    return "3.9.x"


def _create_scram_cluster(ctx, subnet_ids, sg_id) -> str:
    kafka = ctx.client("kafka")
    name = ctx.unique_name("sim2real-order-")
    version = _pick_kafka_version(kafka)
    configuration = _acl_enforced_configuration(ctx, kafka)
    resp = kafka.create_cluster(
        ClusterName=name,
        KafkaVersion=version,
        NumberOfBrokerNodes=len(subnet_ids),
        BrokerNodeGroupInfo={
            "InstanceType": "kafka.m5.large",
            "ClientSubnets": subnet_ids,
            "SecurityGroups": [sg_id],
            "ConnectivityInfo": {"PublicAccess": {"Type": "DISABLED"}},
        },
        ConfigurationInfo=configuration,
        ClientAuthentication={"Sasl": {"Scram": {"Enabled": True}, "Iam": {"Enabled": True}}},
        EncryptionInfo={"EncryptionInTransit": {"ClientBroker": "TLS", "InCluster": True}},
    )
    arn = resp["ClusterArn"]
    ctx.on_cleanup(lambda: _delete_cluster(ctx, arn))
    _wait_cluster_state(ctx, arn, {"ACTIVE"}, timeout_s=1800)
    return arn


def _acl_enforced_configuration(ctx, kafka):
    """A configuration with allow.everyone.if.no.acl.found=false: a principal acts only on its ACLs.
    It lists every catalog version so it stays valid for whichever version the cluster gets."""
    catalog_versions = sorted({v["Version"] for v in kafka.list_kafka_versions().get("KafkaVersions", [])})
    config = kafka.create_configuration(
        Name=ctx.unique_name("sim2real-msk-acl-cfg-"),
        Description="sim2real: MSK cluster with allow.everyone.if.no.acl.found=false",
        KafkaVersions=catalog_versions,
        ServerProperties=b"allow.everyone.if.no.acl.found=false\n",
    )
    ctx.on_cleanup(lambda: kafka.delete_configuration(Arn=config["Arn"]))
    return {"Arn": config["Arn"], "Revision": config["LatestRevision"]["Revision"]}


def _delete_cluster(ctx, arn: str) -> None:
    kafka = ctx.client("kafka")
    try:
        kafka.delete_cluster(ClusterArn=arn)
    except ClientError as e:
        if e.response["Error"]["Code"] == "NotFoundException":
            return
        raise
    _wait_cluster_deleted(ctx, arn, timeout_s=_teardown_deadline(ctx) - time.monotonic())


def _wait_cluster_state(ctx, arn, target_states, timeout_s=1800.0, interval_s=20.0):
    kafka = ctx.client("kafka")
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        info = kafka.describe_cluster(ClusterArn=arn)["ClusterInfo"]
        last = info["State"]
        if last in target_states:
            return info
        if last == "FAILED":
            raise AssertionError(f"cluster entered FAILED state while waiting for {target_states}")
        time.sleep(interval_s)
    raise AssertionError(f"cluster did not reach {target_states} within {timeout_s}s (last={last})")


def _wait_cluster_deleted(ctx, arn, timeout_s=1800.0, interval_s=20.0):
    kafka = ctx.client("kafka")
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            kafka.describe_cluster(ClusterArn=arn)
        except ClientError as e:
            if e.response["Error"]["Code"] == "NotFoundException":
                return
            raise
        time.sleep(interval_s)
    raise AssertionError("cluster did not delete within timeout")


def _delete_topic(ctx, cluster_arn: str, topic_name: str) -> None:
    kafka = ctx.client("kafka")
    try:
        kafka.delete_topic(ClusterArn=cluster_arn, TopicName=topic_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise
        return


def _wait_topic_status(ctx, cluster_arn, topic_name, target_statuses, timeout_s=300.0, interval_s=5.0):
    kafka = ctx.client("kafka")
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        try:
            info = kafka.describe_topic(ClusterArn=cluster_arn, TopicName=topic_name)
        except kafka.exceptions.NotFoundException:
            # Topic APIs "reflect data that updates approximately every minute"
            # (https://docs.aws.amazon.com/msk/1.0/apireference/clusters-clusterarn-topics.html).
            last = "NotFound"
            time.sleep(interval_s)
            continue
        last = info["Status"]
        if last in target_statuses:
            return info
        time.sleep(interval_s)
    raise AssertionError(f"topic did not reach {target_statuses} within {timeout_s}s (last={last})")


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
