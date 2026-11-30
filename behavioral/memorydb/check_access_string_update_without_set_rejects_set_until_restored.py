"""access-string-update-without-set-rejects-set-until-restored."""
from __future__ import annotations

import io
import json
import secrets
import time
import zipfile

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "access-string-update-without-set-rejects-set-until-restored"
GROUP = "live-cluster"
SERVICES = ["memorydb"]

_NODE = "db.t4g.small"
_VERSION = "7.3"
_GRANT_ALL = "on ~* &* +@all"
_WITHOUT_SET = "on ~* &* +@all -set"
_CREATE_BUDGET_S = 1500
_SETTLE_BUDGET_S = 900
_PROBE_TIMEOUT_S = 60

# The probe runs inside the cluster's VPC: the endpoint answers only there. It opens one TLS
# connection per session, sends each command in RESP2 and returns every reply as JSON.
_HANDLER = r'''
import socket, ssl


def _frame(parts):
    chunks = [("*%d\r\n" % len(parts)).encode()]
    for part in parts:
        data = part.encode("utf-8")
        chunks.append(("$%d\r\n" % len(data)).encode() + data + b"\r\n")
    return b"".join(chunks)


class _Stream:
    def __init__(self, conn):
        self.conn = conn
        self.pending = bytearray()

    def _more(self):
        got = self.conn.recv(32768)
        if not got:
            raise ConnectionError("connection closed by the server")
        self.pending.extend(got)

    def _line(self):
        while True:
            at = self.pending.find(b"\r\n")
            if at >= 0:
                head = bytes(self.pending[:at])
                del self.pending[:at + 2]
                return head
            self._more()

    def _bulk(self, size):
        while len(self.pending) < size + 2:
            self._more()
        body = bytes(self.pending[:size])
        del self.pending[:size + 2]
        return body.decode("utf-8", "replace")

    def read(self):
        head = self._line()
        mark, text = chr(head[0]), head[1:].decode("utf-8", "replace")
        if mark == "+":
            return {"status": text}
        if mark == "-":
            return {"error": text}
        if mark == ":":
            return int(text)
        if mark == "$":
            return None if int(text) < 0 else self._bulk(int(text))
        if mark == "*":
            return None if int(text) < 0 else [self.read() for _ in range(int(text))]
        raise ValueError("unexpected RESP type byte %r" % mark)


def _one(host, port, commands):
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    tls.check_hostname = False
    tls.verify_mode = ssl.CERT_NONE
    raw = socket.create_connection((host, port), timeout=15)
    conn = tls.wrap_socket(raw, server_hostname=host)
    try:
        stream = _Stream(conn)
        replies = []
        for cmd in commands:
            conn.sendall(_frame(cmd))
            replies.append(stream.read())
        return {"replies": replies}
    except Exception as exc:
        return {"broken": "%s: %s" % (type(exc).__name__, exc)}
    finally:
        conn.close()


def handler(event, context):
    host, port = event["host"], int(event["port"])
    out = []
    for commands in event["sessions"]:
        try:
            out.append(_one(host, port, commands))
        except Exception as exc:
            out.append({"broken": "connect %s: %s" % (type(exc).__name__, exc)})
    return out
'''


def _err(exc: ClientError) -> str:
    return exc.response["Error"]["Code"]


def _wait(read, ok, budget_s: float, what: str):
    """Read until ``ok`` holds, backing off from 2 s; raise with the last value at the deadline."""
    end = time.monotonic() + budget_s
    pause = 2.0
    while True:
        last = read()
        if ok(last):
            return last
        if time.monotonic() >= end:
            raise AssertionError(f"{what}; last read {last!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 30.0)


def _cluster(mdb, name: str):
    try:
        return mdb.describe_clusters(ClusterName=name, ShowShardDetails=False)["Clusters"][0]
    except ClientError as exc:
        if _err(exc) == "ClusterNotFoundFault":
            return None
        raise


def _user_status(mdb, name: str) -> str:
    return mdb.describe_users(UserName=name)["Users"][0]["Status"]


def _acl_status(mdb, name: str) -> str:
    return mdb.describe_acls(ACLName=name)["ACLs"][0]["Status"]


def _drop(delete, gone: str, busy: str, budget_s: float = 300) -> None:
    """Delete; retry with backoff while ``busy``; ``gone`` means already deleted."""
    end = time.monotonic() + budget_s
    pause = 2.0
    for _ in range(10):
        try:
            delete()
            return
        except ClientError as exc:
            if _err(exc) == gone:
                return
            if _err(exc) != busy or time.monotonic() >= end:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 60.0)
    delete()


def _remove_cluster(mdb, name: str) -> None:
    """Delete the cluster once it is out of a transition, then wait until it is gone."""
    _wait(lambda: _cluster(mdb, name), lambda c: c is None or c["Status"] in ("available", "deleting"),
          _CREATE_BUDGET_S, f"cluster {name} never settled before its delete")
    current = _cluster(mdb, name)
    if current is not None and current["Status"] != "deleting":
        _drop(lambda: mdb.delete_cluster(ClusterName=name), "ClusterNotFoundFault", "InvalidClusterStateFault")
    _wait(lambda: _cluster(mdb, name), lambda c: c is None, _SETTLE_BUDGET_S, f"cluster {name} still exists")


def _remove_log_group(logs, group: str) -> None:
    """Delete the function's log group until three reads in a row find it absent."""
    clean, end = 0, time.monotonic() + 180
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
        if any(g["logGroupName"] == group for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=group)
            except ClientError as exc:
                if _err(exc) != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > end:
                raise AssertionError(f"log group {group} kept coming back")
            time.sleep(2)


def _ignore_missing(undo, code: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if _err(exc) != code:
                raise

    return run_undo


def _probe_function(ctx, net) -> str:
    """Create the in-VPC RESP probe and return its name once it is Active."""
    iam, lam, logs = ctx.client("iam"), ctx.client("lambda"), ctx.client("logs")
    role = ctx.unique_name("sim2real-mdbacl-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    policy = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
    iam.attach_role_policy(RoleName=role, PolicyArn=policy)
    ctx.on_cleanup(_ignore_missing(lambda: iam.detach_role_policy(RoleName=role, PolicyArn=policy),
                                   "NoSuchEntity"))
    name = ctx.unique_name("sim2real-mdbacl-")
    ctx.on_cleanup(lambda: _remove_log_group(logs, f"/aws/lambda/{name}"))
    archive = io.BytesIO()
    with zipfile.ZipFile(archive, "w") as zf:
        zf.writestr("probe.py", _HANDLER)
    # A new role is not assumable by Lambda at once; no API reports when it is.
    for attempt in range(10):
        try:
            lam.create_function(
                FunctionName=name, Runtime="python3.13", Role=arn, Handler="probe.handler",
                Code={"ZipFile": archive.getvalue()}, Timeout=_PROBE_TIMEOUT_S, MemorySize=256,
                VpcConfig={"SubnetIds": net.subnet_ids, "SecurityGroupIds": [net.security_group_id]},
                Tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            if _err(exc) != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 20))
    ctx.on_cleanup(_ignore_missing(lambda: lam.delete_function(FunctionName=name),
                                   "ResourceNotFoundException"))
    state = _wait(lambda: lam.get_function_configuration(FunctionName=name)["State"],
                  lambda s: s != "Pending", 600, f"function {name} stayed Pending")
    assert state == "Active", f"probe function state is {state!r}, expected 'Active'"
    return name


def _sessions(ctx, fn: str, host: str, port: int, *sessions: list) -> list:
    """Run each command list on its own connection; return each one's replies."""
    lam = ctx.client("lambda", config=Config(read_timeout=_PROBE_TIMEOUT_S + 30))
    answer = lam.invoke(FunctionName=fn, Payload=json.dumps(
        {"host": host, "port": port, "sessions": list(sessions)}).encode())
    body = json.loads(answer["Payload"].read())
    assert "FunctionError" not in answer, f"probe raised: {body!r}"
    for cmds, got in zip(sessions, body, strict=True):
        assert "broken" not in got, f"RESP session {cmds[1:]!r} failed: {got['broken']}"
    return [got["replies"] for got in body]


def _settled_user(mdb, user: str, acl: str) -> None:
    _wait(lambda: (_user_status(mdb, user), _acl_status(mdb, acl)), lambda s: s == ("active", "active"),
          _SETTLE_BUDGET_S, f"user {user} and ACL {acl} never both returned to active")


@tags(
    "axis:rejection", "cap:c4", "concern:data-plane", "concern:negative-classes",
    "dp:native", "plane:control", "plane:data",
                                  "depends:aws-managed-policy:AWSLambdaVPCAccessExecutionRole",
)
def run(ctx) -> None:
    """UpdateUser that drops one command from a user's access string makes the live cluster refuse
    that command to the user with NOPERM while its other commands and an unchanged twin user keep
    working, and restoring the access string lets the same SET through again.
    """
    mdb = ctx.client("memorydb")
    net = ctx.network()
    base = ctx.unique_name("sim2real-mdbacl-")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    subject, twin = f"{base}-a", f"{base}-b"
    secret = {subject: secrets.token_hex(20), twin: secrets.token_hex(20)}

    mdb.create_subnet_group(SubnetGroupName=base, SubnetIds=net.subnet_ids, Tags=tag,
                            Description="sim2real access string update")
    ctx.on_cleanup(lambda: _drop(lambda: mdb.delete_subnet_group(SubnetGroupName=base),
                                 "SubnetGroupNotFoundFault", "SubnetGroupInUseFault"))
    for user in (subject, twin):
        mdb.create_user(UserName=user, AccessString=_GRANT_ALL, Tags=tag,
                        AuthenticationMode={"Type": "password", "Passwords": [secret[user]]})
        ctx.on_cleanup(lambda u=user: _drop(lambda: mdb.delete_user(UserName=u),
                                            "UserNotFoundFault", "InvalidUserStateFault"))
    mdb.create_acl(ACLName=base, UserNames=[subject, twin], Tags=tag)
    ctx.on_cleanup(lambda: _drop(lambda: mdb.delete_acl(ACLName=base), "ACLNotFoundFault",
                                 "InvalidACLStateFault"))
    _wait(lambda: _acl_status(mdb, base), lambda s: s == "active", 300, f"ACL {base} never became active")
    mdb.create_cluster(
        ClusterName=base, NodeType=_NODE, Engine="valkey", EngineVersion=_VERSION, NumShards=1,
        NumReplicasPerShard=0, ACLName=base, SubnetGroupName=base, TLSEnabled=True,
        SecurityGroupIds=[net.security_group_id], SnapshotRetentionLimit=0, Tags=tag,
    )
    ctx.on_cleanup(lambda: _remove_cluster(mdb, base))
    try:
        fn = _probe_function(ctx, net)
    finally:
        cluster = _wait(lambda: _cluster(mdb, base), lambda c: c is not None and c["Status"] != "creating",
                        _CREATE_BUDGET_S, f"cluster {base} never left creating")
    assert cluster["Status"] == "available", f"cluster status is {cluster['Status']!r}, expected 'available'"
    host, port = cluster["ClusterEndpoint"]["Address"], int(cluster["ClusterEndpoint"]["Port"])

    slot = "{" + ctx.unique_name("t") + "}"
    key, twin_key = f"acl:{slot}:subject", f"acl:{slot}:twin"
    login = {u: ["AUTH", u, secret[u]] for u in (subject, twin)}
    ok = {"status": "OK"}

    before = _sessions(ctx, fn, host, port, [login[subject], ["SET", key, "first"], ["GET", key]])
    assert before == [[ok, ok, "first"]], f"full-access user before the update: {before!r}"

    mdb.update_user(UserName=subject, AccessString=_WITHOUT_SET)
    _settled_user(mdb, subject, base)
    refusal = {"error": f"NOPERM User {subject} has no permissions to run the 'set' command"}
    # The ACL change reaches the engine after the control plane settles; poll the engine itself.
    _wait(lambda: _sessions(ctx, fn, host, port, [login[subject], ["SET", key, "first"]])[0],
          lambda r: r == [ok, refusal], _SETTLE_BUDGET_S, "SET was never refused after the update")
    narrowed = _sessions(
        ctx, fn, host, port,
        [login[subject], ["SET", key, "second"], ["GET", key], ["APPEND", key, "+"], ["GET", key]],
        [login[twin], ["SET", twin_key, "twin"], ["GET", twin_key]],
    )
    assert narrowed == [
        [ok, refusal, "first", 6, "first+"],
        [ok, ok, "twin"],
    ], f"after removing set: refused SET, value kept, APPEND allowed, twin unaffected; got {narrowed!r}"

    mdb.update_user(UserName=subject, AccessString=_GRANT_ALL)
    _settled_user(mdb, subject, base)
    _wait(lambda: _sessions(ctx, fn, host, port, [login[subject], ["SET", key, "third"]])[0],
          lambda r: r == [ok, ok], _SETTLE_BUDGET_S, "SET was never allowed again after the restore")
    after = _sessions(ctx, fn, host, port,
                      [login[subject], ["GET", key], ["DEL", key, twin_key], ["EXISTS", key, twin_key]])
    assert after == [[ok, "third", 2, 0]], f"after restoring the access string: {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
