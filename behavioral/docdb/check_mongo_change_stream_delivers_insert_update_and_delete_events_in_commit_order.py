"""mongo-change-stream-delivers-insert-update-and-delete-events-in-commit-order."""
from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import socket
import ssl
import struct
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mongo-change-stream-delivers-insert-update-and-delete-events-in-commit-order"
GROUP = "native-protocol"
SERVICES = ["docdb"]

#: Marks a native data-plane failure, so a socket error in the message is not read as the runner's.
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"
_EVENTS_WAIT_S = 120.0


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """Over the MongoDB wire protocol, a change stream opened on a DocumentDB collection with change
    streams enabled delivers an insert, an update with its changed fields and the looked-up full
    document, and a delete, each keyed by the document's _id, in the order they were written."""
    host, port, password = _writer_endpoint(ctx)
    mongo = _mongo_session(ctx, host, port, _ADMIN_USER, password)
    db, coll = "sim2real", "events"

    _ok(mongo.command({"create": coll, "$db": db}), "create")
    _ok(mongo.command({
        "modifyChangeStreams": 1, "database": db, "collection": coll, "enable": True, "$db": "admin",
    }), "modifyChangeStreams")
    opened = _ok(mongo.command({
        "aggregate": coll,
        "pipeline": [{"$changeStream": {"fullDocument": "updateLookup"}}],
        "cursor": {},
        "$db": db,
    }), "opening the change stream")
    cursor_id = opened["cursor"]["id"]
    assert cursor_id, f"the change stream returned no open cursor: {opened!r}"
    events = list(opened["cursor"].get("firstBatch") or [])

    def drain(want: int) -> None:
        """Read the stream until it has delivered ``want`` events in all."""
        deadline = time.monotonic() + _budget_s(ctx, _EVENTS_WAIT_S)
        while len(events) < want:
            more = _ok(mongo.command({"getMore": _Int64(cursor_id), "collection": coll, "$db": db}), "getMore")
            events.extend(more["cursor"].get("nextBatch") or [])
            if len(events) >= want:
                return
            if time.monotonic() >= deadline:
                if _budget_spent(ctx):
                    raise TimeoutError("reading the change stream: the run budget ended first; not graded")
                raise AssertionError(
                    f"the change stream delivered {len(events)} of {want} events within "
                    f"{_EVENTS_WAIT_S:.0f}s: {events!r}"
                )
            time.sleep(1)

    _ok(mongo.command({"insert": coll, "documents": [{"_id": "k1", "state": "new", "n": 1}], "$db": db}), "insert")
    _ok(mongo.command({
        "update": coll, "updates": [{"q": {"_id": "k1"}, "u": {"$set": {"state": "done"}, "$inc": {"n": 1}}}], "$db": db,
    }), "update")
    # updateLookup reads the document when the event is read, so the update is read before the delete.
    drain(2)
    _ok(mongo.command({"delete": coll, "deletes": [{"q": {"_id": "k1"}, "limit": 1}], "$db": db}), "delete")
    drain(3)

    kinds = [e.get("operationType") for e in events]
    assert kinds == ["insert", "update", "delete"], (
        f"expected the events insert, update, delete in write order, got {kinds!r}: {events!r}"
    )
    assert all(e.get("documentKey") == {"_id": "k1"} for e in events), (
        f"expected every event keyed by {{_id: 'k1'}}, got {[e.get('documentKey') for e in events]!r}"
    )
    assert all(e.get("ns") == {"db": db, "coll": coll} for e in events), (
        f"expected every event's namespace to be {db}.{coll}, got {[e.get('ns') for e in events]!r}"
    )
    insert, update, delete = events
    assert insert.get("fullDocument") == {"_id": "k1", "state": "new", "n": 1}, (
        f"expected the insert event to carry the inserted document, got {insert!r}"
    )
    changed = (update.get("updateDescription") or {}).get("updatedFields")
    assert changed == {"state": "done", "n": 2}, (
        f"expected the update event's updatedFields to be {{state: 'done', n: 2}}, got {update!r}"
    )
    assert update.get("fullDocument") == {"_id": "k1", "state": "done", "n": 2}, (
        f"expected updateLookup to return the updated document, got {update.get('fullDocument')!r}"
    )
    assert "fullDocument" not in delete or delete["fullDocument"] is None, (
        f"expected the delete event to carry no document, got {delete!r}"
    )
    tokens = [e.get("_id") for e in events]
    assert all(tokens) and len({repr(t) for t in tokens}) == 3, (
        f"expected each event to carry its own resume token, got {tokens!r}"
    )


# ===== waits and teardown =====

#: Every teardown wait of one run shares one deadline inside the runner's cleanup budget.
_TEARDOWN_S = 840.0

_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
    {"Key": "sim2real", "Value": CHECK},
]


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _teardown_clock():
    """One run's teardown deadline, started by the first teardown wait that reads it."""
    started: list[float] = []

    def deadline() -> float:
        if not started:
            started.append(time.monotonic() + _TEARDOWN_S)
        return started[0]

    return deadline


def _code(exc: ClientError) -> str:
    """The error code without its modeled Fault/Exception suffix."""
    code = exc.response.get("Error", {}).get("Code") or ""
    for suffix in ("Fault", "Exception"):
        if code.endswith(suffix) and len(code) > len(suffix):
            return code[: -len(suffix)]
    return code


def _until(ctx, probe, done, *, cap_s, what, failed=lambda _: False):
    """Poll ``probe`` until ``done`` holds; raises naming the last observation, at once when
    ``failed`` holds."""
    timeout_s = _budget_s(ctx, cap_s)
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if done(last):
            return last
        if failed(last):
            raise AssertionError(f"{what}: reached a failed state instead: {last!r}")
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"{what}: the run budget ended first; not graded")
            raise AssertionError(f"{what} not reached within {timeout_s:.0f}s; last observed {last!r}")
        time.sleep(2)


def _delete_until_gone(clock, delete, describe, gone_code, busy, what):
    """A cleanup deleting a resource, retried while ``busy(exc)`` holds, then, given a
    ``describe``, waiting until it finds the resource gone."""

    def _cleanup():
        deadline = clock()
        while True:
            try:
                delete()
                break
            except ClientError as exc:
                if _code(exc) == gone_code:
                    return
                if not busy(exc) or time.monotonic() >= deadline:
                    raise
            time.sleep(5)
        while describe is not None and describe() is not None:
            if time.monotonic() >= deadline:
                raise AssertionError(f"{what} still exists at the teardown deadline after its delete")
            time.sleep(5)

    return _cleanup


def _private_group(ctx, clock, port: int, purpose: str) -> str:
    """A security group of this check in the run's network admitting only the in-VPC runner on
    ``port``; its cleanup waits while the deleted datastore's interfaces still hold it."""
    ec2 = ctx.client("ec2")
    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-sg-"),
        Description=f"sim2real {purpose} data plane, in-VPC runner only",
        VpcId=ctx.network().vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _TAGS}],
    )["GroupId"]

    def _cleanup():
        deadline = clock()
        while True:
            try:
                ec2.delete_security_group(GroupId=group_id)
                return
            except ClientError as exc:
                code = exc.response.get("Error", {}).get("Code")
                if code == "InvalidGroup.NotFound":
                    return
                if code != "DependencyViolation" or time.monotonic() >= deadline:
                    raise
            time.sleep(5)

    ctx.on_cleanup(_cleanup)
    ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=[ctx.private_ingress(port)])
    return group_id


# ===== the cluster =====

_INSTANCE_CLASS = "db.t3.medium"
_ENGINE_VERSION = "5.0.0"
_MONGO_PORT = 27017
_ADMIN_USER = "sim2realadmin"
_CLUSTER_WAIT_S = 1800.0
_INSTANCE_FAILED = {
    "failed", "incompatible-network", "incompatible-parameters", "incompatible-restore",
    "inaccessible-encryption-credentials", "storage-full",
}


def _instance(docdb, instance_id):
    try:
        return docdb.describe_db_instances(DBInstanceIdentifier=instance_id)["DBInstances"][0]
    except ClientError as exc:
        if _code(exc) == "DBInstanceNotFound":
            return None
        raise


def _cluster(docdb, cluster_id):
    try:
        return docdb.describe_db_clusters(DBClusterIdentifier=cluster_id)["DBClusters"][0]
    except ClientError as exc:
        if _code(exc) == "DBClusterNotFound":
            return None
        raise


def _writer_endpoint(ctx) -> tuple[str, int, str]:
    """A one-instance cluster in the run's private subnets, admitting only the in-VPC runner.

    Returns ``(host, port, password)`` once the writer instance is available.
    """
    docdb = ctx.client("docdb")
    net = ctx.network()
    clock = _teardown_clock()
    group_id = _private_group(ctx, clock, _MONGO_PORT, "docdb")

    subnet_group = ctx.unique_name("sim2real-behav-docdb-sng-")
    docdb.create_db_subnet_group(
        DBSubnetGroupName=subnet_group,
        DBSubnetGroupDescription="sim2real docdb data plane, private subnets",
        SubnetIds=net.private_subnet_ids[:2],
        Tags=_TAGS,
    )

    ctx.on_cleanup(_delete_until_gone(
        clock,
        lambda: docdb.delete_db_subnet_group(DBSubnetGroupName=subnet_group),
        None,
        "DBSubnetGroupNotFound",
        lambda exc: _code(exc) == "InvalidDBSubnetGroupState",
        f"subnet group {subnet_group}",
    ))

    cluster_id = ctx.unique_name("sim2real-behav-docdb-cl-")
    password = "Sim2Real" + secrets.token_hex(12)
    docdb.create_db_cluster(
        DBClusterIdentifier=cluster_id,
        Engine="docdb",
        EngineVersion=_ENGINE_VERSION,
        MasterUsername=_ADMIN_USER,
        MasterUserPassword=password,
        DBSubnetGroupName=subnet_group,
        VpcSecurityGroupIds=[group_id],
        StorageEncrypted=True,
        DeletionProtection=False,
        Tags=_TAGS,
    )
    ctx.on_cleanup(_delete_until_gone(
        clock,
        lambda: docdb.delete_db_cluster(DBClusterIdentifier=cluster_id, SkipFinalSnapshot=True),
        lambda: _cluster(docdb, cluster_id),
        "DBClusterNotFound",
        lambda exc: _code(exc) == "InvalidDBClusterState",
        f"cluster {cluster_id}",
    ))
    instance_id = ctx.unique_name("sim2real-behav-docdb-in-")
    docdb.create_db_instance(
        DBInstanceIdentifier=instance_id,
        DBClusterIdentifier=cluster_id,
        DBInstanceClass=_INSTANCE_CLASS,
        Engine="docdb",
        Tags=_TAGS,
    )
    ctx.on_cleanup(_delete_until_gone(
        clock,
        lambda: docdb.delete_db_instance(DBInstanceIdentifier=instance_id),
        lambda: _instance(docdb, instance_id),
        "DBInstanceNotFound",
        lambda exc: _code(exc) == "InvalidDBInstanceState",
        f"instance {instance_id}",
    ))
    instance = _until(
        ctx,
        lambda: _instance(docdb, instance_id),
        lambda i: i is not None and i.get("DBInstanceStatus") == "available",
        cap_s=_CLUSTER_WAIT_S,
        what=f"instance {instance_id} available",
        failed=lambda i: i is not None and i.get("DBInstanceStatus") in _INSTANCE_FAILED,
    )
    endpoint = instance.get("Endpoint") or {}
    assert endpoint.get("Address") and endpoint.get("Port"), (
        f"an available instance advertised no Endpoint address and port: {endpoint!r}"
    )
    return endpoint["Address"], endpoint["Port"], password


# ===== the MongoDB wire protocol, framed by hand =====
#
# OP_MSG over TLS with BSON and SCRAM-SHA-1, on the standard library: no Mongo client is in the
# runner's declared dependencies. The session returns each reply document; every assertion is in
# run().

_MONGO_CONNECT_S = 10
_MONGO_IO_S = 30


class _Int64(int):
    """An integer BSON encodes as int64 (``txnNumber`` and cursor ids are longs)."""


class _Binary(bytes):
    """Bytes BSON encodes with an explicit binary subtype (4 is a UUID, for a session id)."""

    def __new__(cls, data: bytes, subtype: int = 0):
        obj = super().__new__(cls, data)
        obj.subtype = subtype
        return obj


def _bson_element(key: str, value) -> bytes:
    name = key.encode() + b"\x00"
    if isinstance(value, bool):
        return b"\x08" + name + (b"\x01" if value else b"\x00")
    if isinstance(value, _Int64):
        return b"\x12" + name + struct.pack("<q", value)
    if isinstance(value, int):
        if -(2**31) <= value < 2**31:
            return b"\x10" + name + struct.pack("<i", value)
        return b"\x12" + name + struct.pack("<q", value)
    if isinstance(value, float):
        return b"\x01" + name + struct.pack("<d", value)
    if isinstance(value, str):
        raw = value.encode() + b"\x00"
        return b"\x02" + name + struct.pack("<i", len(raw)) + raw
    if isinstance(value, bytes):
        subtype = getattr(value, "subtype", 0)
        return b"\x05" + name + struct.pack("<i", len(value)) + bytes([subtype]) + bytes(value)
    if isinstance(value, dict):
        return b"\x03" + name + _bson_doc(value)
    if isinstance(value, list):
        return b"\x04" + name + _bson_doc({str(i): v for i, v in enumerate(value)})
    if value is None:
        return b"\x0a" + name
    raise TypeError(f"cannot BSON-encode {value!r}")


def _bson_doc(doc: dict) -> bytes:
    body = b"".join(_bson_element(k, v) for k, v in doc.items())
    return struct.pack("<i", len(body) + 5) + body + b"\x00"


def _bson_value(kind: int, buf: bytes, pos: int):
    fixed = {0x01: ("<d", 8), 0x09: ("<q", 8), 0x10: ("<i", 4), 0x12: ("<q", 8)}
    if kind in fixed:
        fmt, size = fixed[kind]
        return struct.unpack_from(fmt, buf, pos)[0], pos + size
    if kind in (0x02, 0x0D, 0x0E):  # string, JavaScript code, symbol
        size = struct.unpack_from("<i", buf, pos)[0]
        return buf[pos + 4 : pos + 3 + size].decode(), pos + 4 + size
    if kind in (0x03, 0x04):
        doc, end = _bson_parse(buf, pos)
        return (doc if kind == 0x03 else [doc[str(i)] for i in range(len(doc))]), end
    if kind == 0x05:
        size = struct.unpack_from("<i", buf, pos)[0]
        return _Binary(buf[pos + 5 : pos + 5 + size], buf[pos + 4]), pos + 5 + size
    if kind == 0x07:  # ObjectId
        return buf[pos : pos + 12].hex(), pos + 12
    if kind == 0x08:
        return buf[pos] != 0, pos + 1
    if kind == 0x0A:
        return None, pos
    if kind == 0x11:  # timestamp: (increment, seconds)
        return struct.unpack_from("<II", buf, pos), pos + 8
    if kind == 0x13:  # decimal128, kept as its raw bytes
        return bytes(buf[pos : pos + 16]), pos + 16
    raise ValueError(f"unsupported BSON type 0x{kind:02x} at byte {pos}")


def _bson_parse(buf: bytes, offset: int = 0):
    end = offset + struct.unpack_from("<i", buf, offset)[0]
    pos, doc = offset + 4, {}
    while pos < end - 1:
        kind = buf[pos]
        key_end = buf.index(b"\x00", pos + 1)
        key = buf[pos + 1 : key_end].decode()
        doc[key], pos = _bson_value(kind, buf, key_end + 1)
    return doc, end


class _Mongo:
    """One authenticated OP_MSG session; ``command`` returns the server's reply document."""

    def __init__(self, host: str, port: int):
        raw = socket.create_connection((host, port), timeout=_MONGO_CONNECT_S)
        tls = ssl.create_default_context()
        # The session encrypts without verifying the server's identity (SimParity CONTRACT.md,
        # Artifact TLS): the cluster's CA bundle is not part of the check.
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
        try:
            self._sock = tls.wrap_socket(raw, server_hostname=host)
        except OSError:
            raw.close()
            raise
        self._sock.settimeout(_MONGO_IO_S)
        self._request_id = 0

    def close(self) -> None:
        try:
            self._sock.close()
        except OSError:
            pass

    def _recv(self, n: int) -> bytes:
        out = b""
        while len(out) < n:
            chunk = self._sock.recv(n - len(out))
            if not chunk:
                raise ConnectionError("the server closed the MongoDB connection mid-reply")
            out += chunk
        return out

    def command(self, doc: dict) -> dict:
        self._request_id += 1
        body = struct.pack("<I", 0) + b"\x00" + _bson_doc(doc)
        self._sock.sendall(struct.pack("<iiii", 16 + len(body), self._request_id, 0, 2013) + body)
        length, _, _, opcode = struct.unpack("<iiii", self._recv(16))
        rest = self._recv(length - 16)
        if opcode != 2013:
            raise ValueError(f"the reply's opCode is {opcode}, not OP_MSG (2013)")
        if rest[4] != 0:
            raise ValueError(f"the reply's first OP_MSG section is kind {rest[4]}, not a body")
        return _bson_parse(rest, 5)[0]

    def authenticate(self, username: str, password: str) -> None:
        """SCRAM-SHA-1 against ``admin``; raises AssertionError naming the reply that refused."""
        nonce = base64.b64encode(os.urandom(18)).decode()
        first_bare = f"n={username},r={nonce}"
        start = self.command({
            "saslStart": 1, "mechanism": "SCRAM-SHA-1", "payload": ("n,," + first_bare).encode(),
            "autoAuthorize": 1, "$db": "admin",
        })
        assert start.get("ok") == 1, f"saslStart was refused: {start!r}"
        server_first = bytes(start["payload"]).decode()
        fields = dict(part.split("=", 1) for part in server_first.split(","))
        assert fields["r"].startswith(nonce), f"the server nonce does not extend ours: {server_first!r}"
        digest = hashlib.md5(f"{username}:mongo:{password}".encode()).hexdigest().encode()
        salted = hashlib.pbkdf2_hmac("sha1", digest, base64.b64decode(fields["s"]), int(fields["i"]))
        client_key = hmac.new(salted, b"Client Key", hashlib.sha1).digest()
        final_bare = f"c=biws,r={fields['r']}"
        auth_message = f"{first_bare},{server_first},{final_bare}".encode()
        signature = hmac.new(hashlib.sha1(client_key).digest(), auth_message, hashlib.sha1).digest()
        proof = base64.b64encode(bytes(a ^ b for a, b in zip(client_key, signature))).decode()
        reply = self.command({
            "saslContinue": 1, "conversationId": start["conversationId"],
            "payload": f"{final_bare},p={proof}".encode(), "$db": "admin",
        })
        assert reply.get("ok") == 1, f"saslContinue was refused: {reply!r}"
        server_key = hmac.new(salted, b"Server Key", hashlib.sha1).digest()
        expected = hmac.new(server_key, auth_message, hashlib.sha1).digest()
        verifier = dict(p.split("=", 1) for p in bytes(reply["payload"]).decode().split(","))
        assert base64.b64decode(verifier["v"]) == expected, "the server's SCRAM signature does not verify"
        while not reply.get("done"):
            reply = self.command({
                "saslContinue": 1, "conversationId": start["conversationId"], "payload": b"",
                "$db": "admin",
            })
            assert reply.get("ok") == 1, f"the SCRAM conversation was refused: {reply!r}"


def _mongo_session(ctx, host: str, port: int, username: str, password: str) -> _Mongo:
    """An authenticated session to ``host:port`` once it accepts one, or the data-plane failure.

    Polled: a cluster reports ready a little before its endpoint accepts connections.
    """
    host, port = ctx.endpoint_host(host, int(port))
    deadline = time.monotonic() + _budget_s(ctx, 300.0)
    while True:
        try:
            session = _Mongo(host, port)
            break
        except OSError as exc:
            if time.monotonic() >= deadline:
                if _budget_spent(ctx):
                    raise TimeoutError(f"connecting to {host}:{port}: the run budget ended first; not graded") from exc
                raise AssertionError(
                    f"{DATAPLANE_MARKER}: the advertised endpoint {host}:{port} accepted no TLS "
                    f"connection from inside its VPC ({exc!r}); an endpoint that cannot be "
                    f"connected to is not a data plane"
                ) from exc
            time.sleep(5)
    ctx.on_cleanup(session.close)
    session.authenticate(username, password)
    return session


def _ok(reply: dict, what: str) -> dict:
    """``reply`` when the command succeeded, else an AssertionError naming the reply."""
    assert reply.get("ok") == 1, f"{what} was refused: {reply!r}"
    assert not reply.get("writeErrors"), f"{what} reported writeErrors: {reply['writeErrors']!r}"
    return reply


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
