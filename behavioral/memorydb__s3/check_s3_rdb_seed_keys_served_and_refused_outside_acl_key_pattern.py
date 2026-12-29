"""s3-rdb-seed-keys-served-and-refused-outside-acl-key-pattern."""
from __future__ import annotations

import io
import json
import secrets
import struct
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "s3-rdb-seed-keys-served-and-refused-outside-acl-key-pattern"
GROUP = "seeding"
SERVICES = ["memorydb", "s3"]

_NODE = "db.t4g.small"
_ENGINE_VERSION = "7.2"
_ACCESS = "on ~* &* +@all"
_NARROW = "on ~seed:t* +@read"
_DAY_MS = 86_400_000
_FN_TIMEOUT_S = 60

# Runs beside the cluster in its VPC: one TLS connection, each command sent in RESP2 in order,
# each reply returned as JSON with status and error lines tagged.
_RESP_FN = r'''
import socket
import ssl


def _encode(words):
    parts = [b"*%d\r\n" % len(words)]
    for word in words:
        raw = word.encode("utf-8")
        parts.append(b"$%d\r\n" % len(raw) + raw + b"\r\n")
    return b"".join(parts)


class _Reader:
    def __init__(self, sock):
        self.sock = sock
        self.buf = b""

    def _fill(self):
        chunk = self.sock.recv(65536)
        if not chunk:
            raise ConnectionError("connection closed before the reply ended")
        self.buf += chunk

    def line(self):
        while b"\r\n" not in self.buf:
            self._fill()
        head, _, self.buf = self.buf.partition(b"\r\n")
        return head

    def exact(self, size):
        while len(self.buf) < size + 2:
            self._fill()
        data, self.buf = self.buf[:size], self.buf[size + 2:]
        return data

    def reply(self):
        head = self.line()
        kind, rest = head[:1], head[1:].decode("utf-8")
        if kind == b"+":
            return {"status": rest}
        if kind == b"-":
            return {"error": rest}
        if kind == b":":
            return int(rest)
        if kind == b"$":
            size = int(rest)
            return None if size < 0 else self.exact(size).decode("utf-8", "backslashreplace")
        if kind == b"*":
            size = int(rest)
            return None if size < 0 else [self.reply() for _ in range(size)]
        raise ValueError("unknown RESP reply type %r" % head[:16])


def handler(event, _context):
    tls = ssl.create_default_context()
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE
    replies = []
    with socket.create_connection((event["host"], event["port"]), timeout=20) as raw:
        with tls.wrap_socket(raw, server_hostname=event["host"]) as sock:
            reader = _Reader(sock)
            for words in event["commands"]:
                sock.sendall(_encode(words))
                replies.append(reader.reply())
    return {"replies": replies}
'''


def _code(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if _code(exc) in not_found:
                return
            raise

    return run_undo


def _left(ctx, reserve: float) -> float:
    left = ctx.time_left()
    left = 1500.0 if left is None else left
    return max(30.0, left - reserve)


def _wait_for(read, done, budget_s: float, what: str):
    """Poll ``read()`` until ``done`` holds, backing off from 2 s to 30 s; raise at the deadline."""
    deadline = time.monotonic() + budget_s
    pause = 2.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} within {budget_s:.0f} s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _cluster(mdb, name: str):
    try:
        return mdb.describe_clusters(ClusterName=name)["Clusters"][0]
    except ClientError as exc:
        if _code(exc) == "ClusterNotFoundFault":
            return None
        raise


def _delete_cluster(ctx, mdb, name: str) -> None:
    """Delete the cluster once it can be deleted, wait until it is gone, then drop its snapshots."""
    budget = _left(ctx, 60.0)
    current = _wait_for(lambda: _cluster(mdb, name),
                        lambda c: c is None or c["Status"] not in ("creating", "updating", "snapshotting"),
                        budget, f"cluster {name} never settled for its delete")
    if current is not None and current["Status"] != "deleting":
        try:
            mdb.delete_cluster(ClusterName=name)
        except ClientError as exc:
            if _code(exc) != "ClusterNotFoundFault":
                raise
    _wait_for(lambda: _cluster(mdb, name), lambda c: c is None, _left(ctx, 60.0),
              f"cluster {name} was not deleted")
    snaps = mdb.describe_snapshots(ClusterName=name)["Snapshots"]
    for snap in snaps:
        try:
            mdb.delete_snapshot(SnapshotName=snap["Name"])
        except ClientError as exc:
            if _code(exc) != "SnapshotNotFoundFault":
                raise
    _wait_for(lambda: mdb.describe_snapshots(ClusterName=name)["Snapshots"], lambda s: not s,
              _left(ctx, 30.0), f"snapshots of cluster {name} were not deleted")


def _gone(read, not_found: str) -> bool:
    try:
        read()
    except ClientError as exc:
        if _code(exc) == not_found:
            return True
        raise
    return False


def _retry_in_use(ctx, undo, not_found: str, in_use: str, read=None):
    """A cleanup that waits out ``in_use`` with backoff (at most 10 tries) before it raises, then,
    given ``read``, waits until the read answers ``not_found``: these deletes finish later."""

    def run_undo() -> None:
        pause = 2.0
        for attempt in range(10):
            try:
                undo()
                break
            except ClientError as exc:
                if _code(exc) == not_found:
                    return
                if _code(exc) != in_use or attempt == 9 or _left(ctx, 0.0) <= pause + 30.0:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 60.0)
        if read is not None:
            _wait_for(lambda: _gone(read, not_found), bool, _left(ctx, 30.0),
                      f"delete did not finish ({not_found} never answered)")

    return run_undo


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                  for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
        if doomed:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})


def _reap_log_group(logs, name: str, budget_s: float = 180.0) -> None:
    """Delete the function's log group until three reads in a row find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < 3:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if _code(exc) != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s:.0f} s")
            time.sleep(2)


def _crc64(data: bytes) -> int:
    """The RDB trailer checksum: CRC-64/Jones, reflected, zero initial value."""
    table = []
    for i in range(256):
        c = i
        for _ in range(8):
            c = (c >> 1) ^ 0x95AC9329AC4BC9B5 if c & 1 else c >> 1
        table.append(c)
    crc = 0
    for byte in data:
        crc = table[(crc ^ byte) & 0xFF] ^ (crc >> 8)
    return crc


def _length(n: int) -> bytes:
    if n < 64:
        return bytes([n])
    if n < 16384:
        return bytes([0x40 | (n >> 8), n & 0xFF])
    return b"\x80" + struct.pack(">I", n)


def _text(value: str) -> bytes:
    raw = value.encode("utf-8")
    return _length(len(raw)) + raw


def _rdb(data: dict, number_key: str, number: int, later_key: str, later_ms: int,
         past_key: str, past_ms: int) -> bytes:
    """An RDB v9 file in database 0: strings, a list, a set, a hash, a sorted set, an int16
    string, one key expiring in the future and one whose expiry has already passed."""
    body = bytearray(b"REDIS0009")
    body += b"\xfe" + _length(0)
    body += b"\xfb" + _length(len(data) + 3) + _length(2)
    for key, value in data.items():
        if isinstance(value, str):
            body += b"\x00" + _text(key) + _text(value)
        elif isinstance(value, list) and value and isinstance(value[0], tuple):
            body += b"\x05" + _text(key) + _length(len(value))
            for member, score in value:
                body += _text(member) + struct.pack("<d", score)
        elif isinstance(value, list):
            body += b"\x01" + _text(key) + _length(len(value))
            for item in value:
                body += _text(item)
        elif isinstance(value, set):
            body += b"\x02" + _text(key) + _length(len(value))
            for member in sorted(value):
                body += _text(member)
        else:
            body += b"\x04" + _text(key) + _length(len(value))
            for field, item in value.items():
                body += _text(field) + _text(item)
    body += b"\x00" + _text(number_key) + b"\xc1" + struct.pack("<h", number)
    body += b"\xfc" + struct.pack("<Q", later_ms) + b"\x00" + _text(later_key) + _text("kept")
    body += b"\xfc" + struct.pack("<Q", past_ms) + b"\x00" + _text(past_key) + _text("dropped")
    body += b"\xff"
    return bytes(body) + struct.pack("<Q", _crc64(bytes(body)))


def _deploy_reader(ctx, net) -> str:
    """A function in the cluster's VPC and security group that speaks RESP over TLS."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-mdbs-")
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]})
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    vpc_policy = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
    iam.attach_role_policy(RoleName=role, PolicyArn=vpc_policy)
    ctx.on_cleanup(_teardown(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=vpc_policy),
                             "NoSuchEntity"))
    fn = ctx.unique_name("sim2real-mdbs-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("resp_reader.py", _RESP_FN)
    pause = 2.0
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn,
                Handler="resp_reader.handler", Code={"ZipFile": archive.getvalue()},
                Timeout=_FN_TIMEOUT_S, MemorySize=256, Tags={"sim2real": CHECK},
                VpcConfig={"SubnetIds": net.subnet_ids, "SecurityGroupIds": [net.security_group_id]},
            )
            break
        except ClientError as exc:
            # A new role is refused until it reaches Lambda; no API reports when it has.
            if _code(exc) != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=fn),
                             "ResourceNotFoundException"))
    state = _wait_for(lambda: lam.get_function_configuration(FunctionName=fn)["State"],
                      lambda s: s != "Pending", 600.0, f"function {fn} left Pending")
    assert state == "Active", f"reader function state {state!r}, expected 'Active'"
    return fn


@tags(
    "axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:native",
    "plane:control", "plane:data", "depends:aws-managed-policy:AWSLambdaVPCAccessExecutionRole",
)
def run(ctx) -> None:
    """A cluster seeded from an RDB file in S3 serves every key the file carries, with its type,
    value and expiry and none already expired; a user whose key pattern excludes a seeded key is
    refused it with NOPERM while it reads the seeded key its pattern covers.

    Reference: https://docs.aws.amazon.com/memorydb/latest/devguide/snapshots-seeding-redis.html
    Reference: https://docs.aws.amazon.com/memorydb/latest/devguide/clusters.acls.html
    """
    mdb, s3 = ctx.client("memorydb"), ctx.client("s3")
    net = ctx.network()
    base = ctx.unique_name("sim2real-mdbs-").lower()
    labels = [{"Key": "sim2real", "Value": CHECK}]

    bucket = base
    # S3 refuses a LocationConstraint naming us-east-1, its default Region.
    where = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **where)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    ctx.on_cleanup(_teardown(lambda: _empty_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": labels})

    seed_key = "seed/cluster.rdb"
    now_ms = int(time.time() * 1000)
    data = {
        "seed:text": "loaded from an rdb file",
        "seed:list": ["first", "second", "third"],
        "seed:set": {"red", "green", "blue"},
        "seed:hash": {"field-a": "1", "field-b": "two"},
        "seed:rank": [("low", 1.5), ("high", 20.25)],
    }
    rdb = _rdb(data, "seed:number", 12345, "seed:later", now_ms + 2 * _DAY_MS,
               "seed:past", now_ms - _DAY_MS)
    s3.put_object(Bucket=bucket, Key=seed_key, Body=rdb)
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "SeedRead",
            "Effect": "Allow",
            "Principal": {"Service": f"{ctx.region}.memorydb-snapshot.amazonaws.com"},
            "Action": ["s3:GetObject", "s3:ListBucket", "s3:GetBucketAcl"],
            "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/{seed_key}"],
        }],
    }))

    mdb.create_subnet_group(SubnetGroupName=base, Description="sim2real rdb seed",
                            SubnetIds=net.subnet_ids, Tags=labels)
    ctx.on_cleanup(_retry_in_use(ctx, lambda: mdb.delete_subnet_group(SubnetGroupName=base),
                                 "SubnetGroupNotFoundFault", "SubnetGroupInUseFault"))
    full, narrow = f"{base}-all", f"{base}-text"
    secret = {full: secrets.token_hex(20), narrow: secrets.token_hex(20)}
    for user, access in ((full, _ACCESS), (narrow, _NARROW)):
        mdb.create_user(UserName=user, AccessString=access, Tags=labels,
                        AuthenticationMode={"Type": "password", "Passwords": [secret[user]]})
        ctx.on_cleanup(_retry_in_use(ctx, lambda u=user: mdb.delete_user(UserName=u),
                                     "UserNotFoundFault", "InvalidUserStateFault",
                                     lambda u=user: mdb.describe_users(UserName=u)))
    mdb.create_acl(ACLName=base, UserNames=[full, narrow], Tags=labels)
    ctx.on_cleanup(_retry_in_use(ctx, lambda: mdb.delete_acl(ACLName=base),
                                 "ACLNotFoundFault", "InvalidACLStateFault",
                                 lambda: mdb.describe_acls(ACLName=base)))
    acl = _wait_for(lambda: mdb.describe_acls(ACLName=base)["ACLs"][0]["Status"],
                    lambda s: s == "active", 300.0, f"ACL {base} did not become active")
    assert acl == "active", f"ACL status {acl!r}"

    mdb.create_cluster(
        ClusterName=base, NodeType=_NODE, Engine="valkey", EngineVersion=_ENGINE_VERSION,
        NumShards=1, NumReplicasPerShard=0, ACLName=base, SubnetGroupName=base,
        SecurityGroupIds=[net.security_group_id], TLSEnabled=True, SnapshotRetentionLimit=0,
        SnapshotArns=[f"arn:aws:s3:::{bucket}/{seed_key}"], Tags=labels,
    )
    ctx.on_cleanup(lambda: _delete_cluster(ctx, mdb, base))
    try:
        fn = _deploy_reader(ctx, net)
    finally:
        cluster = _wait_for(lambda: _cluster(mdb, base),
                            lambda c: c is not None and c["Status"] != "creating",
                            _left(ctx, 240.0), f"cluster {base} did not leave creating")
    assert cluster["Status"] == "available", f"seeded cluster is {cluster['Status']!r}"
    endpoint = cluster["ClusterEndpoint"]

    script = [
        (["AUTH", full, secret[full]], {"status": "OK"}),
        (["GET", "seed:text"], data["seed:text"]),
        (["TTL", "seed:text"], -1),
        (["GET", "seed:number"], "12345"),
        (["TYPE", "seed:number"], {"status": "string"}),
        (["LRANGE", "seed:list", "0", "-1"], data["seed:list"]),
        (["TYPE", "seed:list"], {"status": "list"}),
        (["SMEMBERS", "seed:set"], sorted(data["seed:set"])),
        (["TYPE", "seed:set"], {"status": "set"}),
        (["HGETALL", "seed:hash"], data["seed:hash"]),
        (["TYPE", "seed:hash"], {"status": "hash"}),
        (["ZRANGE", "seed:rank", "0", "-1", "WITHSCORES"], ["low", "1.5", "high", "20.25"]),
        (["TYPE", "seed:rank"], {"status": "zset"}),
        (["GET", "seed:later"], "kept"),
        (["PTTL", "seed:later"], "after-one-day"),
        (["EXISTS", "seed:past"], 0),
        (["KEYS", "seed:*"], sorted([*data, "seed:number", "seed:later"])),
        (["AUTH", narrow, secret[narrow]], {"status": "OK"}),
        (["GET", "seed:text"], data["seed:text"]),
        (["HGETALL", "seed:hash"], {"error": "NOPERM No permissions to access a key"}),
        (["GET", "seed:number"], {"error": "NOPERM No permissions to access a key"}),
        (["AUTH", full, secret[full]], {"status": "OK"}),
        (["HGETALL", "seed:hash"], data["seed:hash"]),
        (["GET", "seed:number"], "12345"),
    ]
    lam = ctx.client("lambda", config=Config(read_timeout=_FN_TIMEOUT_S + 30))
    answer = lam.invoke(FunctionName=fn, Payload=json.dumps({
        "host": endpoint["Address"], "port": int(endpoint["Port"]),
        "commands": [words for words, _ in script]}).encode())
    body = json.loads(answer["Payload"].read())
    assert "FunctionError" not in answer, f"reader function raised: {body!r}"
    replies = body["replies"]
    assert len(replies) == len(script), f"{len(replies)} replies for {len(script)} commands"

    wrong = []
    for (words, want), got in zip(script, replies, strict=True):
        if words[0] in ("SMEMBERS", "KEYS") and isinstance(got, list):
            got = sorted(got)
        elif words[0] == "HGETALL" and isinstance(got, list):
            got = dict(zip(got[0::2], got[1::2], strict=True))
        if want == "after-one-day":
            # The file holds an absolute expiry two days out; the seed keeps it, not a fresh TTL.
            if not (isinstance(got, int) and _DAY_MS < got <= 2 * _DAY_MS + 60_000):
                wrong.append((words[:2], "a PTTL between one and two days", got))
        elif got != want:
            wrong.append((words[0] if words[0] == "AUTH" else words, want, got))
    assert not wrong, f"seeded cluster answered differently: {wrong!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
