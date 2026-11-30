"""e2e-cluster-scram-auth-produce-consume-teardown."""
from __future__ import annotations

import json
import secrets
import socket
import ssl
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "e2e-cluster-scram-auth-produce-consume-teardown"
GROUP = "e2e"
SERVICES = ["kafka"]


def _route(ctx, bootstrap: str) -> list[str]:
    """Each broker of a bootstrap string as ctx.endpoint_host gives it (SimParity CONTRACT.md)."""
    pairs = (b.rpartition(":")[::2] for b in bootstrap.split(","))
    return ["%s:%d" % ctx.endpoint_host(h, int(p)) for h, p in pairs]


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:e2e", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A SASL/SCRAM client cannot produce before BatchAssociateScramSecret and produces and consumes every
    message after it; after DeleteTopic the topic leaves ListTopics and DescribeTopic fails with
    NotFoundException and its exact message."""
    from kafka import KafkaConsumer, KafkaProducer

    kafka = ctx.client("kafka")
    kms = ctx.client("kms")
    secretsmanager = ctx.client("secretsmanager")

    net = _provision_private_network(ctx)
    kafka_version = _pick_kafka_version(kafka)
    configuration = _acl_configuration(ctx, kafka)
    name = ctx.unique_name("sim2real-msk-scram-")
    create_resp = kafka.create_cluster_v2(
        ClusterName=name,
        Provisioned={
            "BrokerNodeGroupInfo": {
                "InstanceType": "kafka.m5.large",
                "ClientSubnets": net["subnet_ids"],
                "SecurityGroups": [net["sg_id"]],
                "ConnectivityInfo": {"PublicAccess": {"Type": "DISABLED"}},
            },
            "ConfigurationInfo": configuration,
            "KafkaVersion": kafka_version,
            "NumberOfBrokerNodes": len(net["subnet_ids"]),
            # IAM as well as SCRAM: the run's IAM identity grants the SCRAM user its Kafka ACLs.
            "ClientAuthentication": {"Sasl": {"Scram": {"Enabled": True}, "Iam": {"Enabled": True}}},
            "EncryptionInfo": {"EncryptionInTransit": {"ClientBroker": "TLS"}},
        },
        Tags={"sim2real:managed": "true"},
    )
    cluster_arn = create_resp["ClusterArn"]
    ctx.on_cleanup(lambda: _delete_cluster_and_wait(kafka, cluster_arn))
    _wait_cluster_active(kafka, cluster_arn, timeout_s=2400.0)
    # Granted before the user exists, so the pre-association refusal below is SCRAM's, not an ACL's.
    _grant_scram_acls(ctx, cluster_arn, "sim2realuser")

    topic_name = ctx.unique_name("sim2real-scram-topic-")
    kafka.create_topic(ClusterArn=cluster_arn, TopicName=topic_name, PartitionCount=1, ReplicationFactor=2)
    ctx.on_cleanup(lambda: _delete_topic(kafka, cluster_arn, topic_name))

    # The bootstrap string can lag the cluster reaching ACTIVE.
    bootstrap = _poll_until(
        lambda: kafka.get_bootstrap_brokers(ClusterArn=cluster_arn).get("BootstrapBrokerStringSaslScram"),
        lambda b: bool(b),
        timeout_s=300.0,
        interval_s=15.0,
    )
    assert bootstrap, "no SASL/SCRAM bootstrap broker string returned"
    brokers = _route(ctx, bootstrap)

    key_arn = kms.create_key(
        Description="sim2real msk scram secret key",
        Tags=[{"TagKey": "sim2real:managed", "TagValue": "true"}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda: kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7))
    username, password = "sim2realuser", secrets.token_urlsafe(18)
    secret_name = f"AmazonMSK_{ctx.unique_name('sim2real')}"
    secret_arn = secretsmanager.create_secret(
        Name=secret_name,
        KmsKeyId=key_arn,
        SecretString=json.dumps({"username": username, "password": password}),
        Tags=[{"Key": "sim2real:managed", "Value": "true"}],
    )["ARN"]
    ctx.on_cleanup(lambda: secretsmanager.delete_secret(SecretId=secret_arn, ForceDeleteWithoutRecovery=True))

    # api_version_auto_timeout_ms is not a kafka-python 3 producer config ("Unrecognized configs"),
    # which made every attempt below fail before it reached a broker.
    def _try_produce_once():
        try:
            producer = KafkaProducer(
                bootstrap_servers=brokers,
                security_protocol="SASL_SSL",
                ssl_context=ssl._create_unverified_context(),
                sasl_mechanism="SCRAM-SHA-512",
                sasl_plain_username=username,
                sasl_plain_password=password,
                request_timeout_ms=15000,
                retries=0,
            )
            producer.send(topic_name, b"pre-association-probe").get(timeout=15)
            producer.close(timeout=5)
            return True
        except Exception:
            return False

    # Positive control: the broker's TCP port must be reachable (VPC routing, security group
    # and DNS all sound) before the auth-specific negative below is trusted — otherwise
    # "produce failed" cannot be told apart from "the network never worked at all".
    probe_host, _, probe_port = brokers[0].rpartition(":")
    try:
        with socket.create_connection((probe_host, int(probe_port)), timeout=15):
            pass
    except OSError as exc:
        raise AssertionError(
            f"broker {brokers[0]!r} unreachable over TCP ({exc}); cannot attribute the pre-association "
            "produce failure to SASL/SCRAM rejection rather than network unreachability"
        ) from exc

    # Before association: the SCRAM user does not exist on the brokers yet, so auth must fail.
    assert _try_produce_once() is False, "produce succeeded before the secret was ever associated"

    # BatchAssociateScramSecret is what should make the credential valid.
    assoc = kafka.batch_associate_scram_secret(ClusterArn=cluster_arn, SecretArnList=[secret_arn])
    assert assoc.get("UnprocessedScramSecrets", []) == [], f"secret association failed: {assoc!r}"

    # After association, produce/consume must eventually succeed: MSK "syncs the credential data
    # periodically" and "Changes to your secret take up to 10 minutes to propagate"
    # (https://docs.aws.amazon.com/msk/latest/developerguide/msk-password.html, msk-password-users.html);
    # 180 s was too short on real AWS.
    def _produce_after_association():
        return _try_produce_once()

    ok = _poll_until(_produce_after_association, lambda ok: ok is True, timeout_s=900.0, interval_s=20.0)
    assert ok is True

    payloads = [f"sim2real-msg-{i}".encode() for i in range(5)]
    producer = KafkaProducer(
        bootstrap_servers=brokers,
        security_protocol="SASL_SSL",
        ssl_context=ssl._create_unverified_context(),
        sasl_mechanism="SCRAM-SHA-512",
        sasl_plain_username=username,
        sasl_plain_password=password,
        request_timeout_ms=15000,
    )
    for payload in payloads:
        producer.send(topic_name, payload)
    producer.flush(timeout=30)
    producer.close(timeout=5)

    consumer = KafkaConsumer(
        topic_name,
        bootstrap_servers=brokers,
        security_protocol="SASL_SSL",
        ssl_context=ssl._create_unverified_context(),
        sasl_mechanism="SCRAM-SHA-512",
        sasl_plain_username=username,
        sasl_plain_password=password,
        auto_offset_reset="earliest",
        enable_auto_commit=False,
        consumer_timeout_ms=30000,
    )
    received = {record.value for record in consumer}
    consumer.close()
    assert set(payloads) <= received, f"expected {payloads!r} to be consumable, got {received!r}"

    kafka.delete_topic(ClusterArn=cluster_arn, TopicName=topic_name)
    remaining = _poll_until(
        lambda: [t["TopicName"] for t in kafka.list_topics(ClusterArn=cluster_arn).get("Topics", [])],
        lambda names: topic_name not in names,
        timeout_s=120.0,
        interval_s=5.0,
    )
    assert topic_name not in remaining

    # A delete must also make the id unusable, not merely absent from a list: an independent
    # mutation attempt against the deleted topic must fail with the specific not-found error.
    try:
        kafka.describe_topic(ClusterArn=cluster_arn, TopicName=topic_name)
        raise AssertionError(f"describe_topic succeeded for deleted topic {topic_name!r}")
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        assert code == "NotFoundException", f"expected NotFoundException for deleted topic, got {code}: {exc}"
        message = exc.response["Error"].get("Message")
        assert message == "The requested resource doesn\u2019t exist.", f"DescribeTopic message: {message!r}"


def _acl_configuration(ctx, kafka):
    """A configuration with allow.everyone.if.no.acl.found=false, so the SCRAM user is authorized
    only by the ACLs the check grants. It lists every catalog version so it stays valid for
    whichever version the cluster gets."""
    catalog_versions = sorted({v["Version"] for v in kafka.list_kafka_versions().get("KafkaVersions", [])})
    config = kafka.create_configuration(
        Name=ctx.unique_name("sim2real-msk-acl-cfg-"),
        Description="sim2real: Kafka ACLs alone authorize the SCRAM user",
        KafkaVersions=catalog_versions,
        ServerProperties=b"allow.everyone.if.no.acl.found=false\n",
    )
    ctx.on_cleanup(lambda: kafka.delete_configuration(Arn=config["Arn"]))
    return {"Arn": config["Arn"], "Revision": config["LatestRevision"]["Revision"]}


# ===== helpers =====
def _delete_topic(kafka, cluster_arn, topic_name):
    """The run deletes the topic itself; a topic it left behind is deleted here."""
    try:
        kafka.delete_topic(ClusterArn=cluster_arn, TopicName=topic_name)
    except kafka.exceptions.NotFoundException:
        pass


def _poll_until(probe, predicate, timeout_s=60.0, interval_s=2.0):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"condition not met within {timeout_s}s; last={last!r}")


def _pick_kafka_version(kafka) -> str:
    # Standard brokers accept 3.9.x; 4.2.x runs on Express brokers only.
    status = {v["Version"]: v.get("Status") for v in kafka.list_kafka_versions().get("KafkaVersions", [])}
    if status.get("3.9.x") != "ACTIVE":
        raise AssertionError(f"Kafka 3.9.x is not ACTIVE in ListKafkaVersions: {sorted(status)}")
    return "3.9.x"


def _wait_cluster_active(kafka, cluster_arn, timeout_s=1800.0, interval_s=20.0):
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


def _delete_cluster_and_wait(kafka, cluster_arn, timeout_s=1000.0, interval_s=20.0):
    """Waits until the cluster is gone, so the network teardown after it can succeed."""
    try:
        kafka.delete_cluster(ClusterArn=cluster_arn)
    except kafka.exceptions.NotFoundException:
        return
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        try:
            kafka.describe_cluster_v2(ClusterArn=cluster_arn)
        except kafka.exceptions.NotFoundException:
            return
        time.sleep(interval_s)
    raise AssertionError(f"cluster {cluster_arn} still present {timeout_s}s after DeleteCluster")


def _provision_private_network(ctx):
    """Two private subnets of the shared network in distinct AZs, and a group admitting only the
    in-VPC runner on 9096 (SASL/SCRAM) and 9098 (SASL/IAM)."""
    ec2 = ctx.client("ec2")
    net = ctx.network()
    if len(net.private_subnets) < 2:
        raise AssertionError(f"the shared network has {len(net.private_subnets)} private subnets, need 2")
    sg_id = ec2.create_security_group(
        VpcId=net.vpc_id,
        GroupName=ctx.unique_name("sim2real-msk-sg-"),
        Description="sim2real msk native protocol test",
        TagSpecifications=[
            {"ResourceType": "security-group", "Tags": [{"Key": "Name", "Value": ctx.unique_name("sim2real-msk-net-")}]}
        ],
    )["GroupId"]
    ctx.on_cleanup(lambda: _delete_net(ec2, "delete_security_group", GroupId=sg_id))
    # https://docs.aws.amazon.com/msk/latest/developerguide/port-info.html
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[ctx.private_ingress(9096), ctx.private_ingress(9098)],
    )
    return {"vpc_id": net.vpc_id, "subnet_ids": net.private_subnet_ids[:2], "sg_id": sg_id}


# EC2 network teardown waits for AWS-managed ENIs to leave before it deletes. A load balancer,
# directory, endpoint, cluster, function or instance in this VPC deletes ASYNCHRONOUSLY: its delete
# returns while its ENIs still sit in the subnet / security group, so an immediate DeleteSubnet /
# DeleteSecurityGroup / DeleteVpc fails with DependencyViolation. So wait (bounded) for the
# resource's ENIs to go, retry DependencyViolation inside the same window, and raise a final failure
# naming the ENIs still attached; every other error propagates. The window is
# shared by all of one check's network deletes and fits the suite's cleanup budget.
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


# ===== Kafka ACLs for the SCRAM user, granted over the SASL/IAM listener =====
# The cluster configuration (allow.everyone.if.no.acl.found=false) leaves the SCRAM user with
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
