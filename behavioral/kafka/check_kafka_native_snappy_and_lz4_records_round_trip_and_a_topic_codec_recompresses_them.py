"""kafka-native-snappy-and-lz4-records-round-trip-and-a-topic-codec-recompresses-them."""
from __future__ import annotations

import os
import ssl
import time
import uuid

from behavioral_harness import tags

CHECK = "kafka-native-snappy-and-lz4-records-round-trip-and-a-topic-codec-recompresses-them"
GROUP = "native-dataplane"
SERVICES = ["kafka"]

_IAM_PORT = 9098
# CreateTime values around a fixed past instant, one of them earlier than the record before it.
_T0 = 1_700_000_000_000
# Repeated keys, an empty value and every byte value: header order and bytes belong to the record.
_HEADERS = [("codec-hdr", b"first"), ("codec-hdr", b"second"), ("blank", b""), ("octets", bytes(range(255, -1, -1)))]
_BAD_CODEC_MESSAGE = (
    "Invalid value brotli for configuration compression.type: "
    "String must be one of: uncompressed, zstd, lz4, snappy, gzip, producer"
)


@tags("axis:happy-path", "cap:c2", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """Over the Kafka protocol, snappy and lz4 batches return every record byte for byte with headers,
    CreateTime and offsets, a topic codec recompresses them losslessly, and an unknown codec is refused.

    Reference: https://kafka.apache.org/39/documentation/#topicconfigs_compression.type
    Reference: https://docs.aws.amazon.com/msk/latest/developerguide/iam-access-control.html
    """
    from kafka import KafkaConsumer, KafkaProducer, TopicPartition
    from kafka.admin import ConfigResource
    import lz4.frame  # noqa: F401  the codec kafka-python compresses lz4 records with
    import snappy  # noqa: F401  the codec kafka-python compresses snappy records with

    kafka = ctx.client("kafka")
    net = ctx.network()
    sg_id = _create_broker_security_group(ctx, net.vpc_id)
    cluster_arn = kafka.create_cluster_v2(
        ClusterName=ctx.unique_name("sim2real-msk-codec-"),
        Tags={"sim2real:managed": "true"},
        Provisioned={
            "BrokerNodeGroupInfo": {
                "InstanceType": "kafka.m5.large",
                "ClientSubnets": net.private_subnet_ids[:2],
                "SecurityGroups": [sg_id],
                "ConnectivityInfo": {"PublicAccess": {"Type": "DISABLED"}},
            },
            "KafkaVersion": "3.9.x",
            "NumberOfBrokerNodes": 2,
            "ClientAuthentication": {"Sasl": {"Iam": {"Enabled": True}}},
            "EncryptionInfo": {"EncryptionInTransit": {"ClientBroker": "TLS"}},
        },
    )["ClusterArn"]
    ctx.on_cleanup(lambda: _delete_cluster(kafka, cluster_arn))
    _wait_cluster_active(kafka, cluster_arn, timeout_s=2700.0)
    brokers = _iam_brokers(ctx, kafka, cluster_arn, timeout_s=300.0)
    auth = _iam_client_settings(kafka)

    def produce(topic, codec, records):
        """Send ``records`` to partition 0 as one lingering batch; ``(offset, timestamp)`` of each ack."""
        p = KafkaProducer(bootstrap_servers=brokers, compression_type=codec, linger_ms=500, **auth)
        try:
            futures = [
                p.send(topic, key=k, value=v, headers=_HEADERS, timestamp_ms=ts, partition=0) for k, v, ts in records
            ]
            p.flush(timeout=30)
            return [(md.offset, md.timestamp) for md in (f.get(timeout=30) for f in futures)]
        finally:
            p.close(timeout=10)

    def read_back(topic, want):
        """Every record field a consumer decodes, for the first ``want`` records of partition 0."""
        tp = TopicPartition(topic, 0)
        c = KafkaConsumer(bootstrap_servers=brokers, enable_auto_commit=False, auto_offset_reset="earliest", **auth)
        try:
            c.assign([tp])
            records = []
            deadline = time.monotonic() + 60.0
            while len(records) < want and time.monotonic() < deadline:
                records += c.poll(timeout_ms=2000).get(tp, [])
            end = c.end_offsets([tp])[tp]
        finally:
            c.close()
        fields = [
            (r.offset, r.key, r.value, list(r.headers), r.timestamp, r.timestamp_type,
             r.serialized_key_size, r.serialized_value_size)
            for r in records
        ]
        return fields, end

    def batch(codec):
        """Compressible text, incompressible bytes, a null key, a null value, empty key and value."""
        return [
            (f"{codec}-text".encode(), f"{codec} compressible line\n".encode() * 400, _T0),
            (None, os.urandom(4096), _T0 + 1500),
            (f"{codec}-null-value".encode(), None, _T0 - 2500),
            (b"", b"", _T0 + 3000),
        ]

    def expected(records, first_offset):
        return [
            (first_offset + i, k, v, _HEADERS, ts, 0, -1 if k is None else len(k), -1 if v is None else len(v))
            for i, (k, v, ts) in enumerate(records)
        ]

    def shown(fields):
        return [(o, k, None if v is None else len(v), ts - _T0, tt, ks, vs) for o, k, v, _h, ts, tt, ks, vs in fields]

    suffix = uuid.uuid4().hex[:10]
    mixed_t, snappy_t, lz4_t, bad_t = (f"sim2real-{kind}-{suffix}" for kind in ("producer-codec", "snappy", "lz4", "bad"))
    keep = {"retention.ms": "-1"}  # the CreateTime values lie in the past
    admin = _admin_client(brokers, auth, timeout_s=300.0)
    try:
        admin = _create_topics(
            admin,
            brokers,
            auth,
            {
                mixed_t: {"num_partitions": 1, "replication_factor": 2, "configs": dict(keep)},
                snappy_t: {"num_partitions": 1, "replication_factor": 2, "configs": {**keep, "compression.type": "snappy"}},
            },
        )
        # --- an unknown codec is refused per topic; its legal neighbour in the same request is created ---
        answered = admin.create_topics(
            {
                bad_t: {"num_partitions": 1, "replication_factor": 2, "configs": {**keep, "compression.type": "brotli"}},
                lz4_t: {"num_partitions": 1, "replication_factor": 2, "configs": {**keep, "compression.type": "lz4"}},
            },
            raise_errors=False,
        )
        outcomes = {t["name"]: (t["error_code"], t["error_message"]) for t in answered["topics"]}
        assert outcomes == {bad_t: (40, _BAD_CODEC_MESSAGE), lz4_t: (0, None)}, (
            f"CreateTopics with compression.type brotli and lz4 answered "
            f"{ {('brotli' if n == bad_t else 'lz4'): o for n, o in outcomes.items()}!r}"
        )
        admin.wait_for_topics([mixed_t, snappy_t, lz4_t], timeout_ms=120000)
        listed = set(admin.list_topics())
        assert bad_t not in listed and {mixed_t, snappy_t, lz4_t} <= listed, (
            f"after the refusal: brotli topic listed={bad_t in listed}, "
            f"created topics listed={sorted(t.split('-')[1] for t in {mixed_t, snappy_t, lz4_t} & listed)!r}"
        )

        described = admin.describe_configs(
            [ConfigResource("TOPIC", t, ["compression.type"]) for t in (mixed_t, snappy_t, lz4_t)], config_filter="all"
        )["topic"]
        codecs = {t: described[t]["compression.type"]["value"] for t in (mixed_t, snappy_t, lz4_t)}
        sources = {t: described[t]["compression.type"]["config_source"] for t in (snappy_t, lz4_t)}
        assert codecs == {mixed_t: "producer", snappy_t: "snappy", lz4_t: "lz4"}, (
            f"compression.type of the default, snappy and lz4 topics: {list(codecs.values())!r}"
        )
        assert set(sources.values()) == {"DYNAMIC_TOPIC_CONFIG"}, (
            f"config source of the explicitly set compression.type: {list(sources.values())!r}"
        )

        # --- the producer's codec is kept: a snappy batch, then an lz4 batch, on one partition ---
        snappy_batch, lz4_batch = batch("snappy"), batch("lz4")
        acks = produce(mixed_t, "snappy", snappy_batch) + produce(mixed_t, "lz4", lz4_batch)
        want_acks = [(i, ts) for i, (_k, _v, ts) in enumerate(snappy_batch + lz4_batch)]
        assert acks == want_acks, (
            f"snappy then lz4 batch acknowledged at (offset, timestamp - T0) "
            f"{[(o, ts - _T0) for o, ts in acks]!r}, expected {[(o, ts - _T0) for o, ts in want_acks]!r}"
        )
        got, end = read_back(mixed_t, 8)
        want = expected(snappy_batch, 0) + expected(lz4_batch, 4)
        assert (got, end) == (want, 8), (
            f"snappy and lz4 records did not round-trip byte for byte (end offset {end!r}): "
            f"got {shown(got)!r}, expected {shown(want)!r}"
        )

        # --- a topic codec other than the producer's: the broker recompresses, the records stay the same ---
        for topic, codec in ((snappy_t, "lz4"), (lz4_t, "snappy")):
            records = batch(f"{codec}-recompressed")
            acks = produce(topic, codec, records)
            assert acks == [(i, ts) for i, (_k, _v, ts) in enumerate(records)], (
                f"{codec} batch on a {codecs[topic]} topic acknowledged at (offset, timestamp - T0) "
                f"{[(o, ts - _T0) for o, ts in acks]!r}"
            )
            got, end = read_back(topic, 4)
            want = expected(records, 0)
            assert (got, end) == (want, 4), (
                f"{codec} records on a {codecs[topic]} topic did not round-trip byte for byte (end offset {end!r}): "
                f"got {shown(got)!r}, expected {shown(want)!r}"
            )
    finally:
        admin.close()

    kafka.delete_cluster(ClusterArn=cluster_arn)
    _wait_cluster_gone(kafka, cluster_arn, timeout_s=900.0)


def _create_broker_security_group(ctx, vpc_id):
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-msk-codec-sg-"),
        Description="sim2real kafka codec check",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": "kafka-codec"}]}],
    )["GroupId"]

    def _delete_group():
        deadline = time.monotonic() + 600.0
        while True:
            try:
                ec2.delete_security_group(GroupId=sg_id)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "InvalidGroup.NotFound":
                    return
                if code != "DependencyViolation" or time.monotonic() >= deadline:
                    raise
            time.sleep(15.0)

    ctx.on_cleanup(_delete_group)
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(_IAM_PORT)])
    return sg_id


def _wait_cluster_active(kafka, cluster_arn, timeout_s):
    deadline = time.monotonic() + timeout_s
    state, delay = None, 1.0
    while time.monotonic() < deadline:
        state = kafka.describe_cluster_v2(ClusterArn=cluster_arn)["ClusterInfo"]["State"]
        if state == "ACTIVE":
            return
        if state == "FAILED":
            raise AssertionError("cluster reached FAILED while waiting for ACTIVE")
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    raise AssertionError(f"cluster not ACTIVE within {timeout_s}s (last state={state!r})")


def _wait_cluster_gone(kafka, cluster_arn, timeout_s):
    deadline = time.monotonic() + timeout_s
    delay = 1.0
    while time.monotonic() < deadline:
        try:
            kafka.describe_cluster_v2(ClusterArn=cluster_arn)
        except kafka.exceptions.NotFoundException:
            return
        time.sleep(delay)
        delay = min(delay * 2, 15.0)
    raise AssertionError(f"deleted cluster still described {timeout_s}s after its delete")


def _delete_cluster(kafka, cluster_arn):
    """Delete the cluster once it has left CREATING, and wait until it is gone."""
    deadline = time.monotonic() + 600.0
    delay = 1.0
    while time.monotonic() < deadline:
        try:
            state = kafka.describe_cluster_v2(ClusterArn=cluster_arn)["ClusterInfo"]["State"]
        except kafka.exceptions.NotFoundException:
            return
        if state != "CREATING":
            break
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    try:
        kafka.delete_cluster(ClusterArn=cluster_arn)
    except kafka.exceptions.NotFoundException:
        return
    _wait_cluster_gone(kafka, cluster_arn, timeout_s=900.0)


def _iam_brokers(ctx, kafka, cluster_arn, timeout_s):
    deadline = time.monotonic() + timeout_s
    delay = 1.0
    while time.monotonic() < deadline:
        published = kafka.get_bootstrap_brokers(ClusterArn=cluster_arn).get("BootstrapBrokerStringSaslIam")
        if published:
            pairs = (b.rpartition(":")[::2] for b in published.split(","))
            return ["%s:%d" % ctx.endpoint_host(h, int(p)) for h, p in pairs]
        time.sleep(delay)  # the bootstrap string can trail the cluster reaching ACTIVE
        delay = min(delay * 2, 15.0)
    raise AssertionError("cluster published no SASL/IAM bootstrap broker string")


def _iam_client_settings(kafka):
    """SASL_SSL with an OAUTHBEARER token that is a SigV4-presigned kafka-cluster:Connect URL,
    signed with the credentials the check's own kafka client holds."""
    import base64

    from botocore.auth import SigV4QueryAuth
    from botocore.awsrequest import AWSRequest

    try:
        from kafka.net.sasl.oauth import AbstractTokenProvider
    except ImportError:  # kafka-python before 3.0
        from kafka.sasl.oauth import AbstractTokenProvider

    region = kafka.meta.region_name
    credentials = kafka._request_signer._credentials

    class _SignedConnect(AbstractTokenProvider):
        def token(self):
            request = AWSRequest(method="GET", url=f"https://kafka.{region}.amazonaws.com/?Action=kafka-cluster%3AConnect")
            SigV4QueryAuth(credentials.get_frozen_credentials(), "kafka-cluster", region, expires=900).add_auth(request)
            url = request.url + "&User-Agent=sim2real-kafka-check"
            return base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")

    return {
        "security_protocol": "SASL_SSL",
        "ssl_context": ssl._create_unverified_context(),
        "sasl_mechanism": "OAUTHBEARER",
        "sasl_oauth_token_provider": _SignedConnect(),
        "request_timeout_ms": 30000,
    }


def _admin_client(brokers, auth, timeout_s):
    """An admin client whose cluster metadata request, controller included, has been answered."""
    from kafka.admin import KafkaAdminClient

    deadline = time.monotonic() + timeout_s
    last = None
    for attempt in range(10):  # the IAM listener can trail the cluster reaching ACTIVE
        admin = None
        try:
            admin = KafkaAdminClient(bootstrap_servers=brokers, **auth)
            if admin.describe_cluster().get("controller_id", -1) >= 0:
                return admin
            last = "no controller in the cluster metadata"
        except Exception as exc:
            last = exc
        if admin is not None:
            admin.close()
        if time.monotonic() >= deadline:
            break
        time.sleep(min(60.0, 5.0 * 2**attempt))
    raise AssertionError(f"could not reach the SASL/IAM listener within {timeout_s}s: {last!r}")


def _create_topics(admin, brokers, auth, spec):
    """CreateTopics, sent again on a fresh connection when the broker drops the socket; a retry may
    find a topic the lost attempt made, so it reads results through the metadata wait instead."""
    from kafka.errors import KafkaConnectionError

    for attempt in range(5):
        try:
            admin.create_topics(spec, raise_errors=attempt == 0)
            return admin
        except KafkaConnectionError:
            if attempt == 4:
                raise
        admin.close()
        time.sleep(5.0 * 2**attempt)
        admin = _admin_client(brokers, auth, timeout_s=300.0)
    return admin

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
