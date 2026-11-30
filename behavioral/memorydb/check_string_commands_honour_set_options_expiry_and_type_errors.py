"""string-commands-honour-set-options-expiry-and-type-errors."""
from __future__ import annotations

import io
import json
import secrets
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "string-commands-honour-set-options-expiry-and-type-errors"
GROUP = "live-cluster"
SERVICES = ["memorydb"]

_NODE = "db.t4g.small"
_VERSION = "7.3"
_ACCESS = "on ~* &* +@all"
_CREATE_BUDGET_S = 1500
_DELETE_BUDGET_S = 900
_FN_TIMEOUT_S = 60
_BIG = 65536

# Runs inside the cluster's VPC, where the TLS endpoint answers: one connection, every command
# sent in RESP2 in order, every reply returned as JSON (status and error lines as tagged objects).
_PROBE = r'''
import socket, ssl


def _request(words):
    out = bytearray(b"*%d\r\n" % len(words))
    for word in words:
        data = word.encode("utf-8")
        out += b"$%d\r\n" % len(data) + data + b"\r\n"
    return bytes(out)


def _reader(conn):
    buf = bytearray()

    def need(n):
        while len(buf) < n:
            more = conn.recv(65536)
            if not more:
                raise ConnectionError("server closed the connection")
            buf.extend(more)

    def line():
        while b"\r\n" not in buf:
            need(len(buf) + 1)
        end = buf.index(b"\r\n")
        text = bytes(buf[:end])
        del buf[:end + 2]
        return text

    def value():
        text = line()
        kind, rest = text[:1], text[1:].decode("utf-8", "replace")
        if kind == b"+":
            return {"status": rest}
        if kind == b"-":
            return {"error": rest}
        if kind == b":":
            return int(rest)
        if kind == b"$":
            size = int(rest)
            if size < 0:
                return None
            need(size + 2)
            data = bytes(buf[:size])
            del buf[:size + 2]
            return data.decode("utf-8", "replace")
        if kind == b"*":
            size = int(rest)
            return None if size < 0 else [value() for _ in range(size)]
        raise ValueError("unknown RESP reply %r" % text[:40])

    return value


def handler(event, context):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    replies = []
    try:
        plain = socket.create_connection((event["host"], int(event["port"])), timeout=15)
        conn = ctx.wrap_socket(plain, server_hostname=event["host"])
    except Exception as exc:
        return {"replies": replies, "failure": "connect %s: %s" % (type(exc).__name__, exc)}
    try:
        value = _reader(conn)
        for words in event["commands"]:
            conn.sendall(_request(words))
            replies.append(value())
    except Exception as exc:
        return {"replies": replies, "failure": "%s: %s" % (type(exc).__name__, exc)}
    finally:
        conn.close()
    return {"replies": replies, "failure": None}
'''


def _code(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _until(read, done, budget_s: float, what: str):
    """Poll ``read`` until ``done``; first retry after 2 s, backing off to 30 s; raise at the deadline."""
    deadline, delay = time.monotonic() + budget_s, 2.0
    while True:
        seen = read()
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: last read {seen!r}")
        time.sleep(delay)
        delay = min(delay * 1.5, 30.0)


def _gone_ok(undo, *codes: str):
    """A cleanup running ``undo``; only the resource's own not-found ``codes`` are swallowed."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if _code(exc) not in codes:
                raise

    return run_undo


def _retry_busy(undo, gone: str, busy: str) -> None:
    """Delete, waiting out ``busy`` with backoff for at most 10 attempts."""
    delay = 2.0
    for attempt in range(10):
        try:
            undo()
            return
        except ClientError as exc:
            if _code(exc) == gone:
                return
            if _code(exc) != busy or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 60.0)


def _describe(mdb, name: str):
    try:
        return mdb.describe_clusters(ClusterName=name)["Clusters"][0]
    except ClientError as exc:
        if _code(exc) == "ClusterNotFoundFault":
            return None
        raise


def _delete_cluster(mdb, name: str) -> None:
    """Delete the cluster when it is no longer transitioning, and wait until it is gone."""
    found = _until(lambda: _describe(mdb, name),
                   lambda c: c is None or c["Status"] in ("available", "deleting"),
                   _CREATE_BUDGET_S, f"cluster {name} never settled")
    if found is not None and found["Status"] == "available":
        _retry_busy(lambda: mdb.delete_cluster(ClusterName=name), "ClusterNotFoundFault",
                    "InvalidClusterStateFault")
    _until(lambda: _describe(mdb, name), lambda c: c is None, _DELETE_BUDGET_S,
           f"cluster {name} was not deleted")


def _clear_logs(logs, group: str) -> None:
    """Remove the function's log group; a late flush can recreate it, so delete until it stays gone."""
    absent, deadline = 0, time.monotonic() + 180
    while absent < 3:
        names = [g["logGroupName"] for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]]
        if group in names:
            absent = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if _code(exc) != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {group} reappeared for 180 s")
            time.sleep(2)


def _deploy(ctx, net) -> str:
    """A VPC function beside the cluster that speaks RESP over TLS; returns its name once Active."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-mdbstr-")
    doc = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]})
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=doc,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    managed = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
    iam.attach_role_policy(RoleName=role, PolicyArn=managed)
    ctx.on_cleanup(_gone_ok(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=managed), "NoSuchEntity"))
    fn = ctx.unique_name("sim2real-mdbstr-")
    ctx.on_cleanup(lambda: _clear_logs(logs, f"/aws/lambda/{fn}"))
    blob = io.BytesIO()
    with zipfile.ZipFile(blob, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("resp.py", _PROBE)
    # Lambda cannot assume a just-created role until it propagates, which no API reports.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=fn, Runtime="python3.13", Role=role_arn, Handler="resp.handler",
                Code={"ZipFile": blob.getvalue()}, Timeout=_FN_TIMEOUT_S, MemorySize=256,
                VpcConfig={"SubnetIds": net.subnet_ids, "SecurityGroupIds": [net.security_group_id]},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if _code(exc) != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(_gone_ok(lambda: lam.delete_function(FunctionName=fn), "ResourceNotFoundException"))
    state = _until(lambda: lam.get_function_configuration(FunctionName=fn)["State"],
                   lambda s: s != "Pending", 600, f"function {fn} stayed Pending")
    assert state == "Active", f"RESP function state {state!r}, expected 'Active'"
    return fn


def _big_value() -> str:
    return "".join(chr(ord("a") + i % 26) for i in range(_BIG))


@tags(
    "axis:happy-path", "cap:c4", "concern:data-plane", "concern:negative-classes",
    "concern:representation", "dp:native", "plane:data",
                                           "depends:aws-managed-policy:AWSLambdaVPCAccessExecutionRole",
)
def run(ctx) -> None:
    """A MemoryDB cluster's SET honours NX, XX, GET, EX and KEEPTTL, keeps values binary-safe, and
    answers counters, past expiry and type or syntax misuse with the documented replies and errors.
    """
    mdb = ctx.client("memorydb")
    net = ctx.network()
    name = ctx.unique_name("sim2real-mdbstr-")
    labels = [{"Key": "sim2real", "Value": CHECK}]
    password = secrets.token_hex(20)

    mdb.create_subnet_group(SubnetGroupName=name, Description="sim2real string commands",
                            SubnetIds=net.subnet_ids, Tags=labels)
    ctx.on_cleanup(lambda: _retry_busy(lambda: mdb.delete_subnet_group(SubnetGroupName=name),
                                       "SubnetGroupNotFoundFault", "SubnetGroupInUseFault"))
    mdb.create_user(UserName=name, AccessString=_ACCESS, Tags=labels,
                    AuthenticationMode={"Type": "password", "Passwords": [password]})
    ctx.on_cleanup(lambda: _retry_busy(lambda: mdb.delete_user(UserName=name), "UserNotFoundFault",
                                       "InvalidUserStateFault"))
    mdb.create_acl(ACLName=name, UserNames=[name], Tags=labels)
    ctx.on_cleanup(lambda: _retry_busy(lambda: mdb.delete_acl(ACLName=name), "ACLNotFoundFault",
                                       "InvalidACLStateFault"))
    _until(lambda: mdb.describe_acls(ACLName=name)["ACLs"][0]["Status"], lambda s: s == "active", 300,
           f"ACL {name} never became active")
    mdb.create_cluster(
        ClusterName=name, NodeType=_NODE, Engine="valkey", EngineVersion=_VERSION, NumShards=1,
        NumReplicasPerShard=0, ACLName=name, SubnetGroupName=name, TLSEnabled=True,
        SecurityGroupIds=[net.security_group_id], SnapshotRetentionLimit=0, Tags=labels,
    )
    ctx.on_cleanup(lambda: _delete_cluster(mdb, name))
    try:
        fn = _deploy(ctx, net)
    finally:
        cluster = _until(lambda: _describe(mdb, name), lambda c: c is not None and c["Status"] != "creating",
                         _CREATE_BUDGET_S, f"cluster {name} never left creating")
    assert cluster["Status"] == "available", f"cluster is {cluster['Status']!r}, expected 'available'"
    endpoint = cluster["ClusterEndpoint"]

    tag = "{" + ctx.unique_name("s") + "}"
    k, miss, crlf, num, pad, hsh, ttl, bad, big = (
        f"str:{tag}:{n}" for n in ("k", "miss", "crlf", "num", "pad", "hash", "ttl", "bad", "big"))
    framed = "line1\r\nline2"
    blob = _big_value()
    ok = {"status": "OK"}
    script = [
        (["AUTH", name, password], ok),
        (["SET", k, "a", "NX"], ok),
        (["SET", k, "b", "NX"], None),
        (["GET", k], "a"),
        (["SET", k, "c", "XX"], ok),
        (["SET", miss, "z", "XX"], None),
        (["EXISTS", miss], 0),
        (["SET", k, "d", "GET"], "c"),
        (["GET", k], "d"),
        (["GETDEL", k], "d"),
        (["GET", k], None),
        (["SET", crlf, framed], ok),
        (["GET", crlf], framed),
        (["STRLEN", crlf], len(framed)),
        (["SET", big, blob], ok),
        (["STRLEN", big], _BIG),
        (["GETRANGE", big, str(_BIG - 6), "-1"], blob[-6:]),
        (["SET", num, "10"], ok),
        (["INCRBY", num, "5"], 15),
        (["INCRBYFLOAT", num, "0.5"], "15.5"),
        (["INCR", num], {"error": "ERR value is not an integer or out of range"}),
        (["GET", num], "15.5"),
        (["SETRANGE", pad, "3", "xy"], 5),
        (["GET", pad], "\x00\x00\x00xy"),
        (["HSET", hsh, "f", "v"], 1),
        (["GET", hsh], {"error": "WRONGTYPE Operation against a key holding the wrong kind of value"}),
        (["SET", hsh, "plain"], ok),
        (["TYPE", hsh], {"status": "string"}),
        (["SET", ttl, "v1", "EX", "100"], ok),
        (["TTL", ttl], "1..100"),
        (["SET", ttl, "v2", "KEEPTTL"], ok),
        (["TTL", ttl], "1..100"),
        (["SET", ttl, "v3"], ok),
        (["TTL", ttl], -1),
        (["PEXPIREAT", ttl, "1"], 1),
        (["EXISTS", ttl], 0),
        (["TTL", ttl], -2),
        (["SET", bad, "v", "EX", "0"], {"error": "ERR invalid expire time in 'set' command"}),
        (["SET", bad, "v", "NX", "XX"], {"error": "ERR syntax error"}),
        (["EXISTS", bad], 0),
        (["DEL", k, miss, crlf, num, pad, hsh, ttl, bad, big], 5),
        (["EXISTS", k, miss, crlf, num, pad, hsh, ttl, bad, big], 0),
    ]
    lam = ctx.client("lambda", config=Config(read_timeout=_FN_TIMEOUT_S + 30))
    answer = lam.invoke(FunctionName=fn, Payload=json.dumps({
        "host": endpoint["Address"], "port": int(endpoint["Port"]),
        "commands": [cmd for cmd, _ in script]}).encode())
    body = json.loads(answer["Payload"].read())
    assert "FunctionError" not in answer, f"RESP function raised: {body!r}"
    assert body["failure"] is None, f"RESP session broke after {len(body['replies'])} replies: {body['failure']}"
    replies = body["replies"]
    assert len(replies) == len(script), f"{len(replies)} replies for {len(script)} commands"

    wrong = []
    for (cmd, want), got in zip(script[1:], replies[1:], strict=True):
        if want == "1..100":
            fits = isinstance(got, int) and 1 <= got <= 100
        else:
            fits = got == want
        if not fits:
            shown = [w if len(w) <= 40 else f"<{len(w)} chars>" for w in cmd]
            wrong.append((shown, want if not isinstance(want, str) or len(want) <= 40 else "<value>", got))
    assert replies[0] == ok, f"AUTH as the cluster's ACL user answered {replies[0]!r}"
    assert not wrong, f"{len(wrong)} command(s) answered otherwise (command, expected, got): {wrong!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
