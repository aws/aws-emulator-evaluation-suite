"""kafka-native-codecs-headers-timestamps-partition-growth-transactions-and-seeks."""
from __future__ import annotations

import ssl
import time
import uuid

from behavioral_harness import tags

CHECK = "kafka-native-codecs-headers-timestamps-partition-growth-transactions-and-seeks"
GROUP = "native-dataplane"
SERVICES = ["kafka"]

_IAM_PORT = 9098
# A fixed CreateTime in the past; the topic holding it keeps records forever (retention.ms=-1).
_BASE_TS = 1_700_000_000_000
# Header order and repeated keys are part of the record (KIP-82).
_HEADERS = [("sim2real-trace", b"one"), ("sim2real-trace", b"two"), ("empty", b""), ("bin", bytes(range(256)))]


@tags("axis:happy-path", "cap:c2", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """Over the Kafka protocol, records keep codec, headers and timestamps, time and seek lookups land
    on exact offsets, grown partitions reach consumers, a shrink is refused and aborts stay hidden.

    Reference: https://kafka.apache.org/39/documentation/#semantics
    Reference: https://docs.aws.amazon.com/msk/latest/developerguide/iam-access-control.html
    """
    from kafka import KafkaConsumer, KafkaProducer, TopicPartition
    from kafka.errors import OffsetOutOfRangeError
    import zstandard  # noqa: F401  the codec kafka-python compresses zstd records with

    kafka = ctx.client("kafka")
    net = ctx.network()
    sg_id = _create_broker_security_group(ctx, net.vpc_id)
    configuration = _create_transaction_log_configuration(ctx, kafka)
    cluster_arn = kafka.create_cluster_v2(
        ClusterName=ctx.unique_name("sim2real-msk-native-"),
        Tags={"sim2real:managed": "true"},
        Provisioned={
            "BrokerNodeGroupInfo": {
                "InstanceType": "kafka.m5.large",
                "ClientSubnets": net.private_subnet_ids[:2],
                "SecurityGroups": [sg_id],
                "ConnectivityInfo": {"PublicAccess": {"Type": "DISABLED"}},
            },
            "ConfigurationInfo": configuration,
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

    def consumer(*topics, **kw):
        kw.setdefault("auto_offset_reset", "earliest")
        return KafkaConsumer(*topics, bootstrap_servers=brokers, enable_auto_commit=False, **kw, **auth)

    def producer(**kw):
        return KafkaProducer(bootstrap_servers=brokers, **kw, **auth)

    suffix = uuid.uuid4().hex[:10]
    codec_t, append_t, grow_t, idem_t, txn_t = (
        f"sim2real-{kind}-{suffix}" for kind in ("codec", "append", "grow", "idem", "txn")
    )
    admin = _admin_client(brokers, auth, timeout_s=300.0)
    try:
        admin = _create_topics(
            admin,
            brokers,
            auth,
            {
                codec_t: {"num_partitions": 1, "replication_factor": 2, "configs": {"retention.ms": "-1"}},
                append_t: {"num_partitions": 1, "replication_factor": 2, "configs": {"message.timestamp.type": "LogAppendTime"}},
                grow_t: {"num_partitions": 2, "replication_factor": 2},
                idem_t: {"num_partitions": 1, "replication_factor": 2},
                txn_t: {"num_partitions": 1, "replication_factor": 2},
            }
        )
        admin.wait_for_topics([codec_t, append_t, grow_t, idem_t, txn_t], timeout_ms=120000)

        # --- one record per codec, each with the same headers and its own CreateTime ---
        tp = TopicPartition(codec_t, 0)
        sent = []
        for i, codec in enumerate(("none", "gzip", "zstd")):
            key, ts = f"key-{codec}".encode(), _BASE_TS + i * 1000
            value = f"{codec} payload ".encode() * 200 + uuid.uuid4().hex.encode()
            p = producer(compression_type=None if codec == "none" else codec)
            try:
                md = p.send(codec_t, key=key, value=value, headers=_HEADERS, timestamp_ms=ts).get(timeout=30)
            finally:
                p.close(timeout=10)
            assert (md.offset, md.timestamp) == (i, ts), (
                f"{codec} record acknowledged at (offset, timestamp)={(md.offset, md.timestamp - _BASE_TS)!r}, "
                f"expected {(i, ts - _BASE_TS)!r} relative to the base timestamp"
            )
            sent.append((i, key, value, _HEADERS, ts, 0))
        c = consumer()
        try:
            c.assign([tp])
            got = [(r.offset, r.key, r.value, list(r.headers), r.timestamp, r.timestamp_type) for r in _drain(c, tp, 3)]
        finally:
            c.close()
        assert got == sent, (
            "uncompressed, gzip and zstd records did not round-trip byte for byte with headers and CreateTime: "
            f"got {[(o, k, len(v), h, t - _BASE_TS, tt) for o, k, v, h, t, tt in got]!r}"
        )

        # --- ListOffsets by timestamp: the first offset whose timestamp is at or after the target ---
        c = consumer()
        try:
            lookups = {}
            for delta in (-1, 0, 500, 2000, 2001):
                hit = c.offsets_for_times({tp: _BASE_TS + delta})[tp]
                lookups[delta] = None if hit is None else (hit.offset, hit.timestamp - _BASE_TS)
            bounds = (c.beginning_offsets([tp])[tp], c.end_offsets([tp])[tp])
        finally:
            c.close()
        assert lookups == {-1: (0, 0), 0: (0, 0), 500: (1, 1000), 2000: (2, 2000), 2001: None}, (
            f"offsets_for_times by delta from the base timestamp returned {lookups!r}"
        )
        assert bounds == (0, 3), f"(beginning, end) offsets of the codec topic were {bounds!r}, expected (0, 3)"

        # --- LogAppendTime: the broker replaces the producer's timestamp and reports it on the ack ---
        atp = TopicPartition(append_t, 0)
        p = producer()
        try:
            md = p.send(append_t, value=b"append-time", timestamp_ms=_BASE_TS).get(timeout=30)
        finally:
            p.close(timeout=10)
        c = consumer()
        try:
            c.assign([atp])
            rec = _drain(c, atp, 1)
            hit = c.offsets_for_times({atp: md.timestamp})[atp]
        finally:
            c.close()
        assert md.timestamp > _BASE_TS, "a LogAppendTime topic acknowledged the producer's own timestamp"
        assert [(r.offset, r.timestamp, r.timestamp_type) for r in rec] == [(0, md.timestamp, 1)], (
            f"LogAppendTime record read as {[(r.offset, r.timestamp - md.timestamp, r.timestamp_type) for r in rec]!r} "
            "(offset, timestamp minus the acknowledged one, type); expected [(0, 0, 1)]"
        )
        assert hit is not None and (hit.offset, hit.timestamp) == (0, md.timestamp), (
            f"offsets_for_times at the broker timestamp returned {hit!r}"
        )

        # --- seeks: end, beginning, an explicit offset, and one past the log end ---
        c = consumer()
        try:
            c.assign([tp])
            c.seek_to_end(tp)
            at_end = c.position(tp)
            c.seek_to_beginning(tp)
            at_start = c.position(tp)
            c.seek(tp, 2)
            after_seek = [(r.offset, r.key) for r in _drain(c, tp, 1)]
            after_read = c.position(tp)
        finally:
            c.close()
        assert (at_end, at_start) == (3, 0), f"positions after seek_to_end, seek_to_beginning: {(at_end, at_start)!r}"
        assert (after_seek, after_read) == ([(2, b"key-zstd")], 3), (
            f"seek to offset 2 then read gave {after_seek!r} and position {after_read!r}"
        )
        c = consumer(auto_offset_reset="none")
        try:
            c.assign([tp])
            c.seek(tp, 103)
            refused, leaked = None, []
            deadline = time.monotonic() + 60.0
            while refused is None and time.monotonic() < deadline:
                try:
                    leaked += c.poll(timeout_ms=2000).get(tp, [])
                except OffsetOutOfRangeError as exc:
                    refused = exc
            c.seek(tp, 0)
            control = [r.offset for r in _drain(c, tp, 3)]
        finally:
            c.close()
        assert refused is not None, "a fetch at offset 103 of a 3-record log was never refused"
        assert (refused.errno, refused.args[0]) == (1, {tp: 103}), (
            f"out-of-range fetch refused with errno {refused.errno!r} and args {refused.args!r}, "
            "expected OFFSET_OUT_OF_RANGE (1) for the partition at 103"
        )
        assert leaked == [] and control == [0, 1, 2], (
            f"out-of-range fetch returned {len(leaked)} record(s); a later seek to 0 read offsets {control!r}"
        )
        c = consumer(auto_offset_reset="latest")
        try:
            c.assign([tp])
            c.seek(tp, 103)
            deadline = time.monotonic() + 60.0
            while c.position(tp) == 103 and time.monotonic() < deadline:
                c.poll(timeout_ms=2000)
            reset_to = c.position(tp)
        finally:
            c.close()
        assert reset_to == 3, f"an out-of-range position under auto_offset_reset=latest reset to {reset_to!r}, expected 3"

        # --- idempotent producer: every acknowledged record lands once, in order ---
        itp = TopicPartition(idem_t, 0)
        p = producer(enable_idempotence=True, acks="all")
        try:
            acked = [p.send(idem_t, value=f"idem-{i}".encode()).get(timeout=30).offset for i in range(5)]
        finally:
            p.close(timeout=10)
        c = consumer()
        try:
            c.assign([itp])
            read = [(r.offset, r.value) for r in _drain(c, itp, 5)]
            end = c.end_offsets([itp])[itp]
        finally:
            c.close()
        want = [(i, f"idem-{i}".encode()) for i in range(5)]
        assert (acked, read, end) == ([0, 1, 2, 3, 4], want, 5), (
            f"idempotent producer: acked offsets {acked!r}, read {read!r}, end offset {end!r}"
        )

        # --- partition growth through CreatePartitions, seen by a subscribed group member ---
        p = producer()
        try:
            before = [p.send(grow_t, value=f"grow-{i}".encode(), partition=i).get(timeout=30).offset for i in (0, 1)]
        finally:
            p.close(timeout=10)
        member = consumer(grow_t, group_id=ctx.unique_name("sim2real-grow-group-"), metadata_max_age_ms=5000)
        try:
            first = _poll_until(member, lambda seen: len(seen) >= 2, timeout_s=120.0)
            first_assignment = sorted(t.partition for t in member.assignment())
            member.commit()
            admin.create_partitions({grow_t: 4})
            shrink = admin.create_partitions({grow_t: 3}, raise_errors=False).results[0]
            same = admin.create_partitions({grow_t: 4}, raise_errors=False).results[0]
            absent_t = grow_t + "-absent"
            absent = admin.create_partitions({absent_t: 5}, raise_errors=False).results[0]
            led = _led_partitions(admin, grow_t, want=4, timeout_s=120.0)
            p = producer()
            try:
                grown = p.send(grow_t, value=b"grow-3", partition=3).get(timeout=30).offset
            finally:
                p.close(timeout=10)
            later = _poll_until(
                member, lambda seen: seen and len(member.assignment()) == 4, timeout_s=180.0
            )
            final_assignment = sorted(t.partition for t in member.assignment())
            ends = member.end_offsets([TopicPartition(grow_t, i) for i in range(4)])
        finally:
            member.close(autocommit=False)
        assert (before, first, first_assignment) == ([0, 0], [(0, 0, b"grow-0"), (1, 0, b"grow-1")], [0, 1]), (
            f"before growth: acked {before!r}, member read {first!r} with assignment {first_assignment!r}"
        )
        assert (shrink.error_code, shrink.error_message) == (
            37,
            "Topic currently has 4 partitions, which is higher than the requested 3.",
        ), f"CreatePartitions 4 -> 3 answered {(shrink.error_code, shrink.error_message)!r}"
        assert (same.error_code, same.error_message) == (37, "Topic already has 4 partitions."), (
            f"CreatePartitions 4 -> 4 answered {(same.error_code, same.error_message)!r}"
        )
        assert (absent.error_code, absent.error_message) == (3, f"The topic '{absent_t}' does not exist."), (
            f"CreatePartitions on a missing topic answered {(absent.error_code, absent.error_message)!r}"
        )
        assert led == [0, 1, 2, 3], f"after growth to 4 and two refusals the topic has led partitions {led!r}"
        assert (grown, later, final_assignment) == (0, [(3, 0, b"grow-3")], [0, 1, 2, 3]), (
            f"after growth: new partition acked at {grown!r}, member read {later!r} "
            f"with assignment {final_assignment!r}"
        )
        assert {t.partition: o for t, o in ends.items()} == {0: 1, 1: 1, 2: 0, 3: 1}, (
            f"end offsets after growth: { {t.partition: o for t, o in ends.items()}!r}"
        )

        # --- transactions: committed, aborted, committed; each commit or abort adds a control record ---
        ttp = TopicPartition(txn_t, 0)
        p = producer(transactional_id=ctx.unique_name("sim2real-txn-id-"))
        try:
            p.init_transactions()
            for values, commit in (((b"A1", b"A2"), True), ((b"B1",), False), ((b"C1",), True)):
                p.begin_transaction()
                for value in values:
                    p.send(txn_t, value=value)
                p.flush(timeout=30)  # append the records first, so an abort has something to hide
                if commit:
                    p.commit_transaction()
                else:
                    p.abort_transaction()
        finally:
            p.close(timeout=10)
        views = {}
        for level in ("read_committed", "read_uncommitted"):
            c = consumer(isolation_level=level)
            try:
                c.assign([ttp])
                end = _end_offset_reaching(c, ttp, 7, timeout_s=60.0)
                records = []
                deadline = time.monotonic() + 60.0
                while c.position(ttp) < end and time.monotonic() < deadline:
                    records += c.poll(timeout_ms=2000).get(ttp, [])
                views[level] = (end, [(r.offset, r.value) for r in records])
            finally:
                c.close()
        assert views["read_uncommitted"] == (7, [(0, b"A1"), (1, b"A2"), (3, b"B1"), (5, b"C1")]), (
            f"read_uncommitted (end offset, records): {views['read_uncommitted']!r}"
        )
        assert views["read_committed"] == (7, [(0, b"A1"), (1, b"A2"), (5, b"C1")]), (
            f"read_committed (last stable offset, records): {views['read_committed']!r}"
        )
    finally:
        admin.close()

    kafka.delete_cluster(ClusterArn=cluster_arn)
    _wait_cluster_gone(kafka, cluster_arn, timeout_s=900.0)


def _drain(consumer, tp, want, timeout_s=60.0):
    """Poll an assigned partition until ``want`` records arrive or the time runs out."""
    records = []
    deadline = time.monotonic() + timeout_s
    while len(records) < want and time.monotonic() < deadline:
        records += consumer.poll(timeout_ms=2000).get(tp, [])
    return records


def _poll_until(consumer, done, timeout_s):
    """``(partition, offset, value)`` of every record a subscribed consumer polls until ``done``."""
    seen = []
    deadline = time.monotonic() + timeout_s
    while not done(seen) and time.monotonic() < deadline:
        for records in consumer.poll(timeout_ms=2000).values():
            seen += [(r.partition, r.offset, r.value) for r in records]
    return sorted(seen)


def _led_partitions(admin, topic, want, timeout_s):
    """The topic's partitions that have a leader, polled until ``want`` of them do."""
    deadline = time.monotonic() + timeout_s
    led = []
    while time.monotonic() < deadline:
        (meta,) = admin.describe_topics([topic])
        led = sorted(p["partition_index"] for p in meta.get("partitions") or [] if p.get("leader_id", -1) >= 0)
        if len(led) >= want:
            break
        time.sleep(2.0)
    return led


def _end_offset_reaching(consumer, tp, want, timeout_s):
    """The partition's end offset under the consumer's isolation level, polled until ``want``:
    a commit or abort marker is written after EndTxn returns."""
    deadline = time.monotonic() + timeout_s
    end = consumer.end_offsets([tp])[tp]
    while end < want and time.monotonic() < deadline:
        time.sleep(2.0)
        end = consumer.end_offsets([tp])[tp]
    return end


def _create_broker_security_group(ctx, vpc_id):
    from botocore.exceptions import ClientError

    ec2 = ctx.client("ec2")
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-msk-native-sg-"),
        Description="sim2real kafka native client check",
        VpcId=vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [{"Key": "sim2real", "Value": "kafka-native"}]}],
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


def _create_transaction_log_configuration(ctx, kafka):
    """A configuration replicating the transaction state log across both brokers of a 2-broker cluster."""
    config = kafka.create_configuration(
        Name=ctx.unique_name("sim2real-msk-txn-cfg-"),
        Description="sim2real: transaction log replicated across both brokers",
        KafkaVersions=["3.9.x"],
        ServerProperties=b"transaction.state.log.replication.factor=2\ntransaction.state.log.min.isr=1\n",
    )
    ctx.on_cleanup(lambda: kafka.delete_configuration(Arn=config["Arn"]))
    return {"Arn": config["Arn"], "Revision": config["LatestRevision"]["Revision"]}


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
