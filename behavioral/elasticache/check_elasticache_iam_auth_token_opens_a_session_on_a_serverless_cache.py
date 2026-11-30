"""elasticache-iam-auth-token-opens-a-session-on-a-serverless-cache."""
from __future__ import annotations

import secrets
import socket
import ssl
import time
from urllib.parse import quote

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "elasticache-iam-auth-token-opens-a-session-on-a-serverless-cache"
GROUP = "user-group"
SERVICES = ["elasticache"]

_MANAGED_TAGS = [
    {"Key": "sim2real:managed", "Value": "true"},
    {"Key": "sim2real:prefix", "Value": "sim2real-behav"},
]
# Tags for the billable resource, so a leftover can be attributed to this check.
_RESOURCE_TAGS = [*_MANAGED_TAGS, {"Key": "sim2real", "Value": CHECK}]

# The refusals Valkey sends, compared whole so a different refusal does not pass.
_NOAUTH = b"-NOAUTH Authentication required."
_WRONGPASS = b"-WRONGPASS invalid username-password pair or user is disabled."

# Marks a native data-plane failure, so errno text such as "Connection refused" in the message
# is not read as an environment error.
DATAPLANE_MARKER = "DATAPLANE_UNIMPLEMENTED"

_CACHE_TIMEOUT_S = 900
_GROUP_TIMEOUT_S = 300
_CONNECT_TIMEOUT_S = 120
_IO_TIMEOUT_S = 15
_TOKEN_EXPIRES_S = 900


def _budget_s(ctx, cap_s):
    """A poll's timeout: cap_s, bounded by the runner's remaining time less 5 s so the poll fails
    with its own message."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _budget_spent(ctx):
    """True when the runner's remaining time, not the wait's own deadline, ended a capped wait."""
    left = ctx.time_left()
    return left is not None and left <= 6.0


def _code(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Code", "")


def _poll(ctx, probe, predicate, *, cap_s: float, interval_s: float, what: str):
    """Poll ``probe`` until ``predicate``; a deadline the run budget ended is not graded."""
    deadline = time.monotonic() + _budget_s(ctx, cap_s)
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"{what}: the run budget ended first; not graded")
            raise AssertionError(f"{what} did not happen within {cap_s}s; last={last!r}")
        time.sleep(interval_s)


# ---- a minimal RESP client -------------------------------------------------------------------


def _resp_encode(*args: str) -> bytes:
    out = [b"*%d\r\n" % len(args)]
    for a in args:
        raw = a.encode()
        out.append(b"$%d\r\n%s\r\n" % (len(raw), raw))
    return b"".join(out)


class _Resp:
    """One TLS connection that sends a command and returns its raw single reply."""

    def __init__(self, host: str, port: int):
        raw = socket.create_connection((host, port), timeout=_IO_TIMEOUT_S)
        tls = ssl.create_default_context()
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
        self._sock = tls.wrap_socket(raw, server_hostname=host)
        self._buf = b""

    def close(self):
        self._sock.close()

    def _fill(self):
        chunk = self._sock.recv(65536)
        if not chunk:
            raise ConnectionError(f"connection closed mid-reply; buffered={self._buf!r}")
        self._buf += chunk

    def _line(self) -> bytes:
        while b"\r\n" not in self._buf:
            self._fill()
        line, self._buf = self._buf.split(b"\r\n", 1)
        return line

    def call(self, *args: str) -> bytes:
        """The reply's first line, with a bulk string's payload appended after a newline."""
        self._sock.sendall(_resp_encode(*args))
        line = self._line()
        if line.startswith(b"$") and line != b"$-1":
            size = int(line[1:])
            while len(self._buf) < size + 2:
                self._fill()
            body, self._buf = self._buf[:size], self._buf[size + 2:]
            return line + b"\n" + body
        return line


def _connect(ctx, host: str, port: int) -> _Resp:
    """A TLS connection once ``host:port`` accepts one; a serverless cache can report 'available'
    a little before its endpoint accepts."""
    last = None
    deadline = time.monotonic() + _budget_s(ctx, _CONNECT_TIMEOUT_S)
    while True:
        try:
            return _Resp(host, port)
        except OSError as exc:
            last = exc
        if time.monotonic() >= deadline:
            if _budget_spent(ctx):
                raise TimeoutError(f"a TLS connection to {host}:{port}: the run budget ended first")
            raise AssertionError(
                f"{DATAPLANE_MARKER}: the serverless cache is available and advertises "
                f"{host}:{port}, but no TLS connection opened there within "
                f"{_CONNECT_TIMEOUT_S}s: {last!r}")
        time.sleep(3)


# ---- the IAM authentication token -----------------------------------------------------------


def _iam_auth_token(client, cache_name: str, user_id: str) -> str:
    """The ElastiCache IAM auth token: a SigV4-presigned ``connect`` request for ``user_id`` on the
    serverless cache, signed client-side with the credentials ``client`` uses, scheme removed."""
    from botocore.auth import SigV4QueryAuth
    from botocore.awsrequest import AWSRequest

    url = (f"http://{cache_name}/?Action=connect&User={quote(user_id, safe='')}"
           f"&ResourceType=ServerlessCache")
    request = AWSRequest(method="GET", url=url)
    frozen = client._request_signer._credentials.get_frozen_credentials()
    SigV4QueryAuth(frozen, "elasticache", client.meta.region_name,
                   expires=_TOKEN_EXPIRES_S).add_auth(request)
    return request.url.removeprefix("http://")


# ---- resources -------------------------------------------------------------------------------


def _security_group(ctx, ec2, port: int) -> str:
    """A security group of this run's own in the shared network, admitting only the in-VPC
    runner on ``port``; its delete waits for the cache's endpoint interfaces to leave."""
    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-behav-eciam-sg-"),
        Description="sim2real elasticache iam auth, in-VPC runner only",
        VpcId=ctx.network().vpc_id,
        TagSpecifications=[{"ResourceType": "security-group", "Tags": _MANAGED_TAGS}],
    )["GroupId"]

    def _delete():
        deadline = time.monotonic() + 900
        while True:
            try:
                ec2.delete_security_group(GroupId=sg_id)
                return
            except ClientError as exc:
                if _code(exc) == "InvalidGroup.NotFound":
                    return
                if _code(exc) != "DependencyViolation" or time.monotonic() >= deadline:
                    raise
            time.sleep(10)

    ctx.on_cleanup(_delete)
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[ctx.private_ingress(port)])
    return sg_id


def _delete_until_gone(delete, describe, gone_code: str, busy_code: str, *,
                       timeout_s: float = 900):
    """Delete, retrying while ``busy_code`` says the resource is still in use, then poll until it
    reads as gone."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            delete()
            break
        except ClientError as exc:
            if _code(exc) == gone_code:
                return
            if _code(exc) != busy_code or time.monotonic() >= deadline:
                raise
        time.sleep(10)
    while True:
        try:
            describe()
        except ClientError as exc:
            if _code(exc) == gone_code:
                return
            raise
        if time.monotonic() >= deadline:
            raise AssertionError(f"still present {timeout_s}s after its delete was accepted")
        time.sleep(10)


def _create_user(ctx, ec, **kwargs) -> dict:
    """A Valkey user of this run's own, its delete registered; returns the CreateUser answer."""
    created = ec.create_user(Engine="valkey", Tags=_MANAGED_TAGS, **kwargs)
    user_id = kwargs["UserId"]
    ctx.on_cleanup(lambda: _delete_until_gone(
        lambda: ec.delete_user(UserId=user_id),
        lambda: ec.describe_users(UserId=user_id), "UserNotFound", "InvalidUserState"))
    return created


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "dp:native", "net:private", "plane:data")
def run(ctx) -> None:
    """A client-side IAM auth token for an IAM-mode user authenticates a TLS session on the
    serverless cache the user's group guards and reads back what it wrote; the same token under
    another user name is refused, and a session that never authenticates gets no command run."""
    ec, ec2 = ctx.client("elasticache"), ctx.client("ec2")
    shared = ctx.network()
    sg_id = _security_group(ctx, ec2, 6379)

    iam_user = ctx.unique_name("sim2real-behav-eciam-")
    other_user = ctx.unique_name("sim2real-behav-eciam-other-")
    default_user = ctx.unique_name("sim2real-behav-eciam-dflt-")
    group_id = ctx.unique_name("sim2real-behav-eciam-grp-")
    cache_name = ctx.unique_name("sim2real-behav-eciam-sl-")

    # The group's default user is disabled, so a session that skips AUTH is refused.
    _create_user(ctx, ec, UserId=default_user, UserName="default", AccessString="off -@all",
                 Passwords=[f"Sim2Real-{secrets.token_hex(12)}"])
    created = _create_user(ctx, ec, UserId=iam_user, UserName=iam_user,
                           AccessString="on ~* +@all", AuthenticationMode={"Type": "iam"})
    assert created["Authentication"]["Type"] == "iam", (
        f"CreateUser with AuthenticationMode iam reported {created['Authentication']!r}")
    _create_user(ctx, ec, UserId=other_user, UserName=other_user, AccessString="on ~* +@all",
                 AuthenticationMode={"Type": "iam"})

    ec.create_user_group(UserGroupId=group_id, Engine="valkey",
                         UserIds=[default_user, iam_user, other_user], Tags=_MANAGED_TAGS)
    ctx.on_cleanup(lambda: _delete_until_gone(
        lambda: ec.delete_user_group(UserGroupId=group_id),
        lambda: ec.describe_user_groups(UserGroupId=group_id), "UserGroupNotFound",
        "InvalidUserGroupState"))
    _poll(ctx, lambda: ec.describe_user_groups(UserGroupId=group_id)["UserGroups"][0]["Status"],
          lambda s: s == "active", cap_s=_GROUP_TIMEOUT_S, interval_s=5,
          what=f"user group {group_id} to become active")

    ec.create_serverless_cache(
        ServerlessCacheName=cache_name, Engine="valkey", UserGroupId=group_id,
        SubnetIds=shared.private_subnet_ids[:2], SecurityGroupIds=[sg_id], Tags=_RESOURCE_TAGS)
    ctx.on_cleanup(lambda: _delete_until_gone(
        lambda: ec.delete_serverless_cache(ServerlessCacheName=cache_name),
        lambda: ec.describe_serverless_caches(ServerlessCacheName=cache_name),
        "ServerlessCacheNotFoundFault", "InvalidServerlessCacheStateFault"))
    cache = _poll(
        ctx, lambda: ec.describe_serverless_caches(ServerlessCacheName=cache_name)
        ["ServerlessCaches"][0],
        lambda c: c["Status"] in ("available", "create-failed"), cap_s=_CACHE_TIMEOUT_S,
        interval_s=10, what=f"serverless cache {cache_name} to become available")
    assert cache["Status"] == "available", f"serverless cache settled in {cache['Status']!r}"
    assert cache.get("UserGroupId") == group_id, (
        f"the cache reports UserGroupId={cache.get('UserGroupId')!r}, not {group_id!r}")
    endpoint = cache["Endpoint"]
    host, port = ctx.endpoint_host(endpoint["Address"], int(endpoint["Port"]))

    token = _iam_auth_token(ec, cache_name, iam_user)
    key, value = f"sim2real:{cache_name}", f"iam-{iam_user}"

    anonymous = _connect(ctx, host, port)
    try:
        for command in (("SET", key, "anonymous"), ("GET", key)):
            reply = anonymous.call(*command)
            assert reply == _NOAUTH, (
                f"{command[0]} on a session that never sent AUTH, with the group's default user "
                f"disabled, answered {reply!r}, not {_NOAUTH!r}")
        reply = anonymous.call("AUTH", other_user, token)
        assert reply == _WRONGPASS, (
            f"AUTH as {other_user!r} with a token signed for {iam_user!r} answered {reply!r}, not "
            f"{_WRONGPASS!r}; the token names its user")
        reply = anonymous.call("GET", key)
        assert reply == _NOAUTH, (
            f"GET after a refused AUTH answered {reply!r}, not {_NOAUTH!r}; a refused AUTH must "
            f"leave the session unauthenticated")
    finally:
        anonymous.close()

    session = _connect(ctx, host, port)
    try:
        reply = session.call("AUTH", iam_user, token)
        assert reply == b"+OK", (
            f"{DATAPLANE_MARKER}: AUTH as IAM user {iam_user!r} with its presigned token answered "
            f"{reply!r}, not +OK")
        got = session.call("GET", key)
        assert got == b"$-1", (
            f"GET {key!r} before any authenticated write returned {got!r}, not a nil reply; the "
            f"refused anonymous SET must have stored nothing")
        assert session.call("SET", key, value) == b"+OK", "SET after IAM AUTH was not +OK"
        got = session.call("GET", key)
        assert got == b"$%d\n%s" % (len(value), value.encode()), (
            f"GET {key!r} after SET returned {got!r}, not the value written")
    finally:
        session.close()

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
