"""e2e-cluster-topic-lifecycle-produce-consume-teardown."""
from __future__ import annotations

import json
import ssl
import time
import uuid

from behavioral_harness import tags

CHECK = "e2e-cluster-topic-lifecycle-produce-consume-teardown"
GROUP = "state-machine"
SERVICES = ["kafka"]


def _route(ctx, bootstrap: str) -> list[str]:
    """Each broker of a bootstrap string as ctx.endpoint_host gives it (SimParity CONTRACT.md)."""
    pairs = (b.rpartition(":")[::2] for b in bootstrap.split(","))
    return ["%s:%d" % ctx.endpoint_host(h, int(p)) for h, p in pairs]


@tags("axis:happy-path", "cap:c1", "cap:c4", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A message produced to a new topic on a new cluster is consumed back over the Kafka wire protocol,
    and after deleting the topic and cluster both resolve to NotFoundException."""
    try:
        from kafka import KafkaConsumer, KafkaProducer  # noqa: F401
    except ImportError:
        raise AssertionError(
            "kafka-python is not installed in this environment; the native Kafka wire "
            "protocol produce/consume round trip cannot be exercised (this is an honest "
            "driver-absent skip, not a network-reachability skip)"
        )

    kafka = ctx.client("kafka")
    net = ctx.network()
    subnet_ids, vpc_id = net.private_subnet_ids[:2], net.vpc_id
    sg_id = _create_runner_security_group(ctx, vpc_id, ctx.unique_name("sim2real-msk-e2e-sg-"))
    kafka_version = _pick_kafka_version(ctx)
    configuration = _acl_enforced_configuration(ctx, kafka)
    secret_arn, username, password = _create_scram_secret(ctx)

    cluster_name = ctx.unique_name("sim2real-msk-e2e-")
    create_resp = kafka.create_cluster_v2(
        ClusterName=cluster_name,
        Tags={"sim2real:managed": "true"},
        Provisioned={
            "BrokerNodeGroupInfo": {
                "InstanceType": "kafka.m5.large",
                "ClientSubnets": subnet_ids,
                "SecurityGroups": [sg_id],
                "ConnectivityInfo": {"PublicAccess": {"Type": "DISABLED"}},
            },
            "ConfigurationInfo": configuration,
            "KafkaVersion": kafka_version,
            "NumberOfBrokerNodes": 2,
            # IAM as well as SCRAM: the run's IAM identity grants the SCRAM user its Kafka ACLs.
            "ClientAuthentication": {"Sasl": {"Scram": {"Enabled": True}, "Iam": {"Enabled": True}}},
            "EncryptionInfo": {"EncryptionInTransit": {"ClientBroker": "TLS"}},
        },
    )
    cluster_arn = create_resp["ClusterArn"]
    ctx.on_cleanup(lambda: _delete_cluster_ignore_missing(ctx, cluster_arn))

    _wait_cluster_active(ctx, cluster_arn, timeout_s=2700.0)
    kafka.batch_associate_scram_secret(ClusterArn=cluster_arn, SecretArnList=[secret_arn])
    _grant_scram_acls(ctx, cluster_arn, username)

    topic_name = ctx.unique_name("sim2real-e2e-topic-")
    kafka.create_topic(
        ClusterArn=cluster_arn, TopicName=topic_name, PartitionCount=1, ReplicationFactor=2
    )
    _wait_topic_status(ctx, cluster_arn, topic_name, "ACTIVE", timeout_s=300.0)

    broker_string = None
    deadline = time.monotonic() + 300.0
    while not broker_string and time.monotonic() < deadline:
        broker_string = kafka.get_bootstrap_brokers(ClusterArn=cluster_arn).get("BootstrapBrokerStringSaslScram")
        if not broker_string:
            time.sleep(15)  # the bootstrap string can lag the cluster reaching ACTIVE
    assert broker_string, "cluster returned no SASL/SCRAM bootstrap broker string"
    bootstrap_servers = _route(ctx, broker_string)

    payload = f"sim2real-payload-{uuid.uuid4().hex}".encode()
    _produce_and_consume(bootstrap_servers, username, password, topic_name, payload)

    kafka.delete_topic(ClusterArn=cluster_arn, TopicName=topic_name)
    _wait_topic_gone(ctx, cluster_arn, topic_name, timeout_s=300.0)

    kafka.delete_cluster(ClusterArn=cluster_arn)
    _wait_cluster_gone(ctx, cluster_arn, timeout_s=900.0)

    topic_final_code = _error_code(
        lambda: kafka.describe_topic(ClusterArn=cluster_arn, TopicName=topic_name)
    )
    assert topic_final_code == "NotFoundException", (
        f"deleted topic {topic_name!r} should resolve to NotFoundException, got {topic_final_code!r}"
    )
    cluster_final_code = _error_code(lambda: kafka.describe_cluster_v2(ClusterArn=cluster_arn))
    assert cluster_final_code == "NotFoundException", (
        f"deleted cluster {cluster_arn!r} should resolve to NotFoundException, got {cluster_final_code!r}"
    )


def _error_code(fn):
    from botocore.exceptions import ClientError

    try:
        fn()
        return None
    except ClientError as e:
        return e.response["Error"]["Code"]


def _create_runner_security_group(ctx, vpc_id: str, name: str) -> str:
    """A group admitting only the in-VPC runner on 9096 and 9098, the SASL/SCRAM and SASL/IAM
    ports. Its delete runs after the cluster is gone and retries while ENIs drain."""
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
        IpPermissions=[ctx.private_ingress(port) for port in (9096, 9098)],
    )
    return sg_id


def _acl_enforced_configuration(ctx, kafka):
    """A configuration with allow.everyone.if.no.acl.found=false: a principal acts only on its ACLs."""
    config = kafka.create_configuration(
        Name=ctx.unique_name("sim2real-msk-acl-cfg-"),
        Description="sim2real: MSK cluster with allow.everyone.if.no.acl.found=false",
        KafkaVersions=["3.9.x"],
        ServerProperties=b"allow.everyone.if.no.acl.found=false\n",
    )
    ctx.on_cleanup(lambda: kafka.delete_configuration(Arn=config["Arn"]))
    return {"Arn": config["Arn"], "Revision": config["LatestRevision"]["Revision"]}


def _pick_kafka_version(ctx) -> str:
    # Standard brokers accept 3.9.x; 4.2.x runs on Express brokers only.
    kafka = ctx.client("kafka")
    status = {v["Version"]: v.get("Status") for v in kafka.list_kafka_versions().get("KafkaVersions", [])}
    if status.get("3.9.x") != "ACTIVE":
        raise AssertionError(f"Kafka 3.9.x is not ACTIVE in ListKafkaVersions: {sorted(status)}")
    return "3.9.x"


def _create_scram_secret(ctx):
    kms = ctx.client("kms")
    sm = ctx.client("secretsmanager")
    key_id = kms.create_key(
        Description="sim2real MSK SCRAM secret CMK",
        Tags=[{"TagKey": "sim2real:managed", "TagValue": "true"}],
    )["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(
        lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    )
    secret_name = ctx.unique_name("AmazonMSK_sim2real-")
    username = "sim2realuser"
    password = uuid.uuid4().hex + uuid.uuid4().hex[:8]
    secret = sm.create_secret(
        Name=secret_name,
        KmsKeyId=key_id,
        SecretString=json.dumps({"username": username, "password": password}),
        Tags=[{"Key": "sim2real:managed", "Value": "true"}],
    )
    secret_arn = secret["ARN"]
    ctx.on_cleanup(lambda: _delete_secret(sm, secret_arn))
    return secret_arn, username, password


def _delete_secret(sm, secret_arn, timeout_s=60.0):
    """Force-delete a secret and wait until it reads as gone, so its KMS key is retired after it."""
    sm.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True)
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:  # the secret deletes in the background
        try:
            sm.describe_secret(SecretId=secret_arn)
        except sm.exceptions.ResourceNotFoundException:
            return
        time.sleep(2.0)
    raise AssertionError(f"secret {secret_arn} still present {timeout_s}s after its delete")


def _wait_cluster_active(ctx, cluster_arn: str, timeout_s: float) -> None:
    kafka = ctx.client("kafka")
    deadline = time.monotonic() + timeout_s
    state = None
    while time.monotonic() < deadline:
        state = kafka.describe_cluster_v2(ClusterArn=cluster_arn)["ClusterInfo"]["State"]
        if state == "ACTIVE":
            return
        if state == "FAILED":
            raise AssertionError("cluster transitioned to FAILED while waiting for ACTIVE")
        time.sleep(30)
    raise AssertionError(f"cluster never reached ACTIVE within {timeout_s}s (last state={state})")


def _wait_topic_status(ctx, cluster_arn: str, topic_name: str, want: str, timeout_s: float) -> None:
    kafka = ctx.client("kafka")
    deadline = time.monotonic() + timeout_s
    status = None
    while time.monotonic() < deadline:
        try:
            status = kafka.describe_topic(ClusterArn=cluster_arn, TopicName=topic_name)["Status"]
        except kafka.exceptions.NotFoundException:
            # Topic APIs "reflect data that updates approximately every minute"
            # (https://docs.aws.amazon.com/msk/1.0/apireference/clusters-clusterarn-topics.html).
            status = "NotFound"
        if status == want:
            return
        time.sleep(5)
    raise AssertionError(f"topic never reached {want} within {timeout_s}s (last status={status})")


def _wait_topic_gone(ctx, cluster_arn: str, topic_name: str, timeout_s: float) -> None:
    kafka = ctx.client("kafka")
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if _error_code(lambda: kafka.describe_topic(ClusterArn=cluster_arn, TopicName=topic_name)) == (
            "NotFoundException"
        ):
            return
        time.sleep(5)
    raise AssertionError(f"deleted topic {topic_name} never resolved to NotFoundException")


def _wait_cluster_gone(ctx, cluster_arn: str, timeout_s: float) -> None:
    kafka = ctx.client("kafka")
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if _error_code(lambda: kafka.describe_cluster_v2(ClusterArn=cluster_arn)) == "NotFoundException":
            return
        time.sleep(15)
    raise AssertionError(f"deleted cluster {cluster_arn} never resolved to NotFoundException")


def _delete_cluster_ignore_missing(ctx, cluster_arn: str) -> None:
    from botocore.exceptions import ClientError

    kafka = ctx.client("kafka")
    deadline = time.monotonic() + 600.0
    while time.monotonic() < deadline:  # a CREATING cluster refuses DeleteCluster
        try:
            state = kafka.describe_cluster_v2(ClusterArn=cluster_arn)["ClusterInfo"]["State"]
        except kafka.exceptions.NotFoundException:
            return
        if state != "CREATING":
            break
        time.sleep(15)
    try:
        kafka.delete_cluster(ClusterArn=cluster_arn)
    except ClientError as e:
        if e.response["Error"]["Code"] != "NotFoundException":
            raise
    _wait_cluster_gone(ctx, cluster_arn, timeout_s=900.0)  # the cluster deletes in the background


def _produce_and_consume(bootstrap_servers, username, password, topic_name, payload) -> None:
    from kafka import KafkaConsumer, KafkaProducer

    producer = KafkaProducer(
        bootstrap_servers=bootstrap_servers,
        security_protocol="SASL_SSL",
        ssl_context=ssl._create_unverified_context(),
        sasl_mechanism="SCRAM-SHA-512",
        sasl_plain_username=username,
        sasl_plain_password=password,
        request_timeout_ms=30000,
    )
    try:
        producer.send(topic_name, payload).get(timeout=30)
        producer.flush(timeout=30)
    finally:
        producer.close(timeout=10)

    consumer = KafkaConsumer(
        topic_name,
        bootstrap_servers=bootstrap_servers,
        security_protocol="SASL_SSL",
        ssl_context=ssl._create_unverified_context(),
        sasl_mechanism="SCRAM-SHA-512",
        sasl_plain_username=username,
        sasl_plain_password=password,
        auto_offset_reset="earliest",
        consumer_timeout_ms=30000,
        group_id=f"sim2real-{uuid.uuid4().hex}",
    )
    try:
        received = [msg.value for msg in consumer]
    finally:
        consumer.close()
    assert payload in received, (
        f"produced payload {payload!r} was never observed by the consumer; got {received!r}"
    )


# ===== Kafka ACLs for the SCRAM user, granted over the SASL/IAM listener =====
# The cluster's configuration (allow.everyone.if.no.acl.found=false) leaves the SCRAM user with
# no grant: its produce fails with TopicAuthorizationFailed and its consume with
# GroupAuthorizationFailed (both observed on real AWS), and MSK has no control-plane API for Kafka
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
            time.sleep(15.0)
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
            time.sleep(15.0)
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
