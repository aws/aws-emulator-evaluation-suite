"""registration-prunes-a-stale-ui-connection-on-gone-and-still-notifies-the-live-ui."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import socket
import ssl
import struct
import sys
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "registration-prunes-a-stale-ui-connection-on-gone-and-still-notifies-the-live-ui"
GROUP = "variation"
SERVICES = ['apigatewayv2', 'apigatewaymanagementapi', 'dynamodb', 'lambda', 'logs']


@tags("axis:happy-path", "cap:c3", "cap:c6", "concern:data-plane", "concern:e2e", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A UI row whose connection is gone makes the handler's callback fail with HTTP 410, which prunes
    that row, while the live UI still gets node_discovered and the agent its reply: a lost $disconnect
    must not break fan-out to the clients that remain."""
    est = _estate(ctx, endpoint="https")
    table = est["tables"]["connections"]
    mgmt = ctx.client("apigatewaymanagementapi",
                      endpoint_url=ctx.stage_url(est["api_endpoint"], _STAGE, management=True))
    live = _ws_connect(ctx, est)
    _register_ui(live)
    live_id = _poll_items(ctx, table, lambda items: len(items) == 1, "the live UI row")[0][
        "connectionId"]["S"]
    gone = _ws_connect(ctx, est)
    _register_ui(gone)
    rows = _poll_items(ctx, table, lambda items: len(items) == 2, "the second UI row")
    gone_id = next(r["connectionId"]["S"] for r in rows if r["connectionId"]["S"] != live_id)

    # The second UI's connection ends; its $disconnect removes the row, as it should.
    mgmt.delete_connection(ConnectionId=gone_id)
    _poll_items(ctx, table, lambda items: [r["connectionId"]["S"] for r in items] == [live_id],
                "the row $disconnect deletes for the ended connection")
    # A $disconnect that never ran leaves exactly this row behind.
    ctx.client("dynamodb").put_item(TableName=table, Item={
        "connectionId": {"S": gone_id}, "type": {"S": "ui"}, "userId": {"S": "anonymous"},
        "connectedAt": {"N": str(int(time.time() * 1000))}})

    agent = _ws_connect(ctx, est)
    reply = _register(agent, "flint-stale-ui")
    assert reply.get("type") == "registration_success", f"the agent's registration reply is {reply!r}"
    note = _next_json(live, lambda m: m.get("nodeId") == reply["nodeId"])
    assert (note.get("type"), note.get("hostname")) == ("node_discovered", "flint-stale-ui"), (
        f"the live UI was notified with {note!r}")
    rows = _poll_items(ctx, table, lambda items: gone_id not in {r["connectionId"]["S"] for r in items},
                       "the stale UI row pruned by the handler's 410 branch")
    kinds = sorted((r["type"]["S"], r["connectionId"]["S"] == live_id) for r in rows)
    assert kinds == [("agent", False), ("ui", True)], (
        f"after the prune the connections table holds {kinds!r}, expected the agent and the live UI")
    # The prune came from the handler's 410 branch, not from a late $disconnect: it logs the line.
    _log_messages(ctx, est["group"], "Connection gone, removing from table")


def _register_ui(ws) -> dict:
    """Send register_ui until the nodes_list reply arrives (the callback grant propagates first)."""
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        ws.send(json.dumps({"action": "register_ui", "userId": "anonymous"}))
        frame = ws.recv(10)
        if frame is not None:
            msg = json.loads(frame)
            assert msg.get("type") == "nodes_list", f"register_ui was answered {msg!r}"
            return msg
        assert time.monotonic() < deadline, (
            f"no nodes_list reply within {_PROPAGATION_DEADLINE_S}s of re-sending register_ui")


def _next_json(ws, predicate) -> dict:
    """The first JSON frame on ``ws`` satisfying ``predicate``, within the propagation deadline."""
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    seen = []
    while True:
        left = deadline - time.monotonic()
        assert left > 0 and not ws.closed, f"no matching frame arrived; the socket received {seen!r}"
        frame = ws.recv(min(left, 10))
        if frame is None:
            continue
        msg = json.loads(frame)
        if predicate(msg):
            return msg
        seen.append(msg)


#: Every stack-pinned physical name (flint-agent-message, flint-websocket-connections, flint-nodes,
#: flint-deployments, flint-agent-scripts-<account>) is minted from ctx.unique_name instead.
_PREFIX = "sim2real-flint-"
_TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-flint"}
#: The six variables the CDK stack declares. WEBSOCKET_ENDPOINT is deliberately NOT among them:
#: that omission is the scenario's primary fault.
_DECLARED_ENV_KEYS = (
    "CONNECTIONS_TABLE_NAME", "WEBSOCKET_CONNECTIONS_TABLE", "DEPLOYMENTS_TABLE",
    "NODES_TABLE", "DEPLOYMENTS_TABLE_NAME", "NODES_TABLE_NAME",
)
_STAGE = "prod"
_ROUTES = ("$connect", "$default", "$disconnect")
#: A fresh role, function, permission and stage converge within a minute; the tail is the deadline.
_PROPAGATION_DEADLINE_S = 120
_LOG_DEADLINE_S = 120
#: A late log flush can recreate a deleted group; it must stay gone this long, inside the tail
#: deadline. Declaring the deadline also lifts the suite's cleanup budget past the 60 s default,
#: which a full teardown of this estate (socket close, API, function, group, role, tables) needs.
_LOG_QUIET_S = 20
_LOG_REAP_DEADLINE_S = 330


def _name(ctx, kind: str) -> str:
    return ctx.unique_name(f"{_PREFIX}{kind}-")


def _handler_zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("agent-message.js", _HANDLER_JS)
    return buf.getvalue()


def _tables(ctx) -> dict:
    """The stack's three PAY_PER_REQUEST tables, each keyed by one string attribute."""
    ddb = ctx.client("dynamodb")
    names = {}
    for role, key in (("connections", "connectionId"), ("nodes", "nodeId"),
                      ("deployments", "deploymentId")):
        name = _name(ctx, role)
        ddb.create_table(
            TableName=name, BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[{"AttributeName": key, "AttributeType": "S"}],
            KeySchema=[{"AttributeName": key, "KeyType": "HASH"}],
            Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()],
        )
        ctx.on_cleanup(lambda n=name: _quiet(lambda: ctx.client("dynamodb").delete_table(TableName=n),
                                             f"dynamodb table {n}"))
        names[role] = name
    return names


def _wait_tables(ctx, names: dict) -> None:
    ddb = ctx.client("dynamodb")
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        states = {n: ddb.describe_table(TableName=n)["Table"]["TableStatus"] for n in names.values()}
        if set(states.values()) == {"ACTIVE"}:
            return
        assert time.monotonic() < deadline, f"tables did not reach ACTIVE: {states!r}"
        time.sleep(2)


def _role(ctx, tables: dict) -> tuple[str, str]:
    """The stack's LambdaExecutionRole: basic execution plus item access to the three tables."""
    iam = ctx.client("iam")
    name = _name(ctx, "role")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": k, "Value": v} for k, v in _TAGS.items()])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(ctx, name))
    iam.attach_role_policy(
        RoleName=name, PolicyArn="arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole")
    table_arns = [f"arn:aws:dynamodb:{ctx.region}:{ctx.account}:table/{t}" for t in tables.values()]
    iam.put_role_policy(RoleName=name, PolicyName="TableAccess", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["dynamodb:PutItem", "dynamodb:GetItem", "dynamodb:UpdateItem",
                       "dynamodb:DeleteItem", "dynamodb:Query", "dynamodb:Scan"],
            "Resource": table_arns}]}))
    return name, arn


def _grant_manage_connections(ctx, role: str, api_id: str) -> None:
    ctx.client("iam").put_role_policy(RoleName=role, PolicyName="ManageConnections",
                                      PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": "execute-api:ManageConnections",
            "Resource": f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*"}]}))


def _drop_role(ctx, name: str) -> None:
    iam = ctx.client("iam")
    try:
        for p in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=p)
        for p in iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]:
            iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"])
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise RuntimeError(f"iam role {name}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(f"iam role {name}: {type(exc).__name__}: {exc}") from exc


def _log_group(ctx, fn: str) -> str:
    """The stack's explicit LambdaLogGroup: the function's default group name, one-week retention."""
    logs = ctx.client("logs")
    group = f"/aws/lambda/{fn}"
    logs.create_log_group(logGroupName=group, tags=_TAGS)
    ctx.on_cleanup(lambda: _reap_log_group(ctx, group))
    logs.put_retention_policy(logGroupName=group, retentionInDays=7)
    return group


def _reap_log_group(ctx, group: str) -> int:
    """Delete the group until it stays gone for _LOG_QUIET_S (bounded); 0 on success.
    delete_function leaves /aws/lambda/<fn>; a late flush from an already-returned invocation
    (the $disconnect a socket close triggers) can recreate it after the delete."""
    logs = ctx.client("logs")
    deadline = time.monotonic() + _LOG_REAP_DEADLINE_S
    quiet_since = None
    try:
        while True:
            present = [g for g in logs.describe_log_groups(logGroupNamePrefix=group)["logGroups"]
                       if g["logGroupName"] == group]
            if present:
                quiet_since = None
                try:
                    logs.delete_log_group(logGroupName=group)
                except ClientError as exc:
                    if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                        raise
            elif quiet_since is None:
                quiet_since = time.monotonic()
            elif time.monotonic() - quiet_since >= _LOG_QUIET_S:
                return 0
            if time.monotonic() > deadline:
                raise RuntimeError(f"log group {group} keeps reappearing")
            time.sleep(4)
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        teardown_code = (getattr(exc, "response", None) or {}).get("Error", {}).get("Code", "")
        if teardown_code not in ("ResourceNotFoundException",):
            raise RuntimeError(f"log group {group}: {type(exc).__name__}: {exc}") from exc
        return 1


def _revoke_logging(ctx, role: str) -> None:
    """Detach the role's log-writing policy BEFORE the group is reaped, so a late flush cannot
    recreate the group. A teardown net: never raises."""
    try:
        ctx.client("iam").detach_role_policy(
            RoleName=role, PolicyArn="arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise RuntimeError(f"iam role {role} logging policy: {exc}") from exc
    except Exception as exc:  # noqa: BLE001
        raise RuntimeError(
            f"iam role {role} logging policy: {type(exc).__name__}: {exc}"
        ) from exc


def _function(ctx, fn: str, role_arn: str, env: dict, group: str) -> str:
    """The stack's MessageHandler: agent-message.handler, 30 s, 128 MB, logging to the declared group.

    A role minted seconds ago is not yet assumable by Lambda; that one refusal is retried, bounded.
    """
    lam = ctx.client("lambda")
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        try:
            arn = lam.create_function(
                FunctionName=fn, Runtime=_RUNTIME, Role=role_arn, Handler="agent-message.handler",
                Code={"ZipFile": _handler_zip()}, Timeout=30, MemorySize=128,
                Environment={"Variables": env},
                LoggingConfig={"LogFormat": "Text", "LogGroup": group}, Tags=_TAGS,
            )["FunctionArn"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or \
                    time.monotonic() > deadline:
                raise
            time.sleep(3)
    ctx.on_cleanup(lambda: _quiet(lambda: ctx.client("lambda").delete_function(FunctionName=fn),
                                  f"lambda function {fn}"))
    _wait_function(ctx, fn)
    return arn


def _wait_function(ctx, fn: str) -> dict:
    lam = ctx.client("lambda")
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        cfg = lam.get_function_configuration(FunctionName=fn)
        if cfg.get("State") == "Active" and cfg.get("LastUpdateStatus", "Successful") == "Successful":
            return cfg
        assert time.monotonic() < deadline, (
            f"function {fn} did not settle: State={cfg.get('State')!r} "
            f"LastUpdateStatus={cfg.get('LastUpdateStatus')!r}")
        time.sleep(2)


def _integration_uri(ctx, fn_arn: str) -> str:
    return f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{fn_arn}/invocations"


def _ws_api(ctx, fn: str, fn_arn: str, *, routes=_ROUTES, permission: bool = True) -> dict:
    """The stack's WebSocket API: body.action selection, one AWS_PROXY integration, prod stage."""
    gw = ctx.client("apigatewayv2")
    api = gw.create_api(Name=_name(ctx, "wsapi"), ProtocolType="WEBSOCKET",
                        RouteSelectionExpression="$request.body.action", Tags=_TAGS)
    api_id = api["ApiId"]
    ctx.on_cleanup(lambda: _quiet(lambda: ctx.client("apigatewayv2").delete_api(ApiId=api_id),
                                  f"websocket api {api_id}"))
    integ = gw.create_integration(ApiId=api_id, IntegrationType="AWS_PROXY",
                                  IntegrationUri=_integration_uri(ctx, fn_arn))["IntegrationId"]
    route_ids = {}
    for key in routes:
        route_ids[key] = gw.create_route(ApiId=api_id, RouteKey=key,
                                         Target=f"integrations/{integ}")["RouteId"]
    dep = gw.create_deployment(ApiId=api_id)["DeploymentId"]
    gw.create_stage(ApiId=api_id, StageName=_STAGE, DeploymentId=dep)
    if permission:
        ctx.client("lambda").add_permission(
            FunctionName=fn, StatementId="ApiGatewayInvoke", Action="lambda:InvokeFunction",
            Principal="apigateway.amazonaws.com",
            SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*")
    return {"api_id": api_id, "api_endpoint": api["ApiEndpoint"], "integration": integ,
            "routes": route_ids, "deployment": dep}


def _estate(ctx, *, endpoint=None, manage_connections=True, permission=True, routes=_ROUTES) -> dict:
    """The WebSocket stack built in boto3, faithful by default: NO WEBSOCKET_ENDPOINT.

    ``endpoint`` is "wss" or "https" to deploy the FIXED twin, whose handler can reply."""
    tables = _tables(ctx)
    role, role_arn = _role(ctx, tables)
    fn = _name(ctx, "msg")
    group = _log_group(ctx, fn)
    env = {
        "CONNECTIONS_TABLE_NAME": tables["connections"],
        "WEBSOCKET_CONNECTIONS_TABLE": tables["connections"],
        "DEPLOYMENTS_TABLE": tables["deployments"],
        "NODES_TABLE": tables["nodes"],
        "DEPLOYMENTS_TABLE_NAME": tables["deployments"],
        "NODES_TABLE_NAME": tables["nodes"],
    }
    # The API id is needed by the role's ManageConnections grant and by the fixed twin's
    # endpoint, so both are applied after the API exists.
    est = {"tables": tables, "role": role, "fn": fn, "group": group}
    fn_arn = _function(ctx, fn, role_arn, env, group)
    ctx.on_cleanup(lambda: _revoke_logging(ctx, role))  # LIFO: runs before the group is reaped
    est.update(_ws_api(ctx, fn, fn_arn, routes=routes, permission=permission))
    est["fn_arn"] = fn_arn
    if manage_connections:
        _grant_manage_connections(ctx, role, est["api_id"])
    if endpoint is not None:
        _set_endpoint(ctx, est, endpoint)
    _wait_tables(ctx, tables)
    return est


def _endpoint_value(ctx, est: dict, form: str) -> str:
    return ctx.stage_url(est["api_endpoint"], _STAGE, management=(form == "https"))


def _set_endpoint(ctx, est: dict, form: str) -> dict:
    """The fix: add WEBSOCKET_ENDPOINT (the stage's wss:// or https:// URL) to the handler."""
    lam = ctx.client("lambda")
    env = dict(lam.get_function_configuration(FunctionName=est["fn"])["Environment"]["Variables"])
    env["WEBSOCKET_ENDPOINT"] = _endpoint_value(ctx, est, form)
    lam.update_function_configuration(FunctionName=est["fn"], Environment={"Variables": env})
    return _wait_function(ctx, est["fn"])


def _log_messages(ctx, group: str, phrase: str, *, minimum: int = 1, since_ms: int = 0) -> list[str]:
    """Poll filter_log_events for a quoted phrase until ``minimum`` events match."""
    logs = ctx.client("logs")
    deadline = time.monotonic() + _LOG_DEADLINE_S
    while True:
        found: list[str] = []
        kw = {"logGroupName": group, "filterPattern": f'"{phrase}"', "startTime": since_ms}
        while True:
            try:
                page = logs.filter_log_events(**kw)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
                page = {}
            found += [e["message"] for e in page.get("events") or []]
            if not page.get("nextToken"):
                break
            kw["nextToken"] = page["nextToken"]
        if len(found) >= minimum:
            return found
        assert time.monotonic() < deadline, (
            f"log group {group!r} holds {len(found)} event(s) matching {phrase!r} after "
            f"{_LOG_DEADLINE_S}s, expected at least {minimum}")
        time.sleep(4)


def _scan_items(ctx, table: str) -> list[dict]:
    ddb = ctx.client("dynamodb")
    items, kw = [], {"TableName": table, "ConsistentRead": True}
    while True:
        page = ddb.scan(**kw)
        items += page.get("Items") or []
        if "LastEvaluatedKey" not in page:
            return items
        kw["ExclusiveStartKey"] = page["LastEvaluatedKey"]


def _quiet(fn, what: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in ("ResourceNotFoundException", "NotFoundException",
                                                   "NoSuchEntity", "NoSuchBucket"):
            raise RuntimeError(f"{what}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc


def _error_code(fn) -> str:
    """The AWS error code fn() raises; raises itself when the call SUCCEEDS."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


_RUNTIME = "nodejs22.x"


def _poll_items(ctx, table: str, predicate, what: str) -> list[dict]:
    """Scan (consistent, paginated) until predicate(items) holds; return the items."""
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        items = _scan_items(ctx, table)
        if predicate(items):
            return items
        assert time.monotonic() < deadline, f"{what} not observed in {table!r}; it holds {items!r}"
        time.sleep(2)


def _now_ms() -> int:
    return int(time.time() * 1000) - 5000


# ===== the WebSocket wire: a minimal RFC 6455 client over stdlib socket/ssl =====
class _WS:
    """One client connection. ``recv`` returns the next text frame, or None when ``timeout`` lapses."""

    def __init__(self, sock, leftover: bytes) -> None:
        self._sock, self._buf, self.closed = sock, leftover, False

    def _exact(self, n: int, deadline: float) -> bytes | None:
        while len(self._buf) < n:
            left = deadline - time.monotonic()
            if left <= 0:
                return None
            self._sock.settimeout(left)
            try:
                chunk = self._sock.recv(65536)
            except (socket.timeout, TimeoutError):
                return None
            if not chunk:
                self.closed = True
                return None
            self._buf += chunk
        out, self._buf = self._buf[:n], self._buf[n:]
        return out

    def recv(self, timeout: float) -> str | None:
        deadline = time.monotonic() + timeout
        while True:
            hdr = self._exact(2, deadline)
            if hdr is None:
                return None
            opcode, length = hdr[0] & 0x0F, hdr[1] & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._exact(2, deadline) or b"\0\0")[0]
            elif length == 127:
                length = struct.unpack("!Q", self._exact(8, deadline) or b"\0" * 8)[0]
            payload = self._exact(length, deadline) if length else b""
            if payload is None:
                return None
            if opcode == 0x8:
                self.closed = True
                return None
            if opcode == 0x9:
                self._frame(0xA, payload)
                continue
            if opcode in (0x1, 0x2):
                return payload.decode("utf-8", "replace")

    def _frame(self, opcode: int, payload: bytes) -> None:
        mask = os.urandom(4)
        n = len(payload)
        head = bytes([0x80 | opcode])
        if n < 126:
            head += bytes([0x80 | n])
        elif n < 65536:
            head += bytes([0x80 | 126]) + struct.pack("!H", n)
        else:
            head += bytes([0x80 | 127]) + struct.pack("!Q", n)
        self._sock.sendall(head + mask + bytes(b ^ mask[i % 4] for i, b in enumerate(payload)))

    def send(self, text: str) -> None:
        self._frame(0x1, text.encode("utf-8"))

    def close(self) -> None:
        if not self.closed:
            try:
                self._frame(0x8, struct.pack("!H", 1000))
            except OSError:
                pass
        self.closed = True
        try:
            self._sock.close()
        except OSError:
            pass


def _ws_open(url: str) -> tuple[int, _WS | None, str]:
    """Open the upgrade; returns (HTTP status, client or None, raw response head)."""
    scheme, rest = url.split("://", 1)
    hostport, _, path = rest.partition("/")
    host, _, port = hostport.partition(":")
    port_n = int(port) if port else (443 if scheme == "wss" else 80)
    raw = socket.create_connection((host, port_n), timeout=20)
    sock = ssl.create_default_context().wrap_socket(raw, server_hostname=host) \
        if scheme == "wss" else raw
    key = base64.b64encode(os.urandom(16)).decode()
    sock.sendall((f"GET /{path} HTTP/1.1\r\nHost: {hostport}\r\nUpgrade: websocket\r\n"
                  f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\n"
                  f"Sec-WebSocket-Version: 13\r\n\r\n").encode())
    sock.settimeout(20)
    resp = b""
    while b"\r\n\r\n" not in resp:
        chunk = sock.recv(4096)
        if not chunk:
            break
        resp += chunk
    head, _, leftover = resp.partition(b"\r\n\r\n")
    text = head.decode("latin-1")
    parts = text.split(" ", 2)
    status = int(parts[1]) if len(parts) > 1 and parts[1].isdigit() else 0
    if status != 101:
        sock.close()
        return status, None, text
    accept = base64.b64encode(hashlib.sha1(
        (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
    assert accept.lower() in text.lower(), f"upgrade answered 101 without the right accept key: {text!r}"
    return status, _WS(sock, leftover), text


def _ws_connect(ctx, est: dict) -> _WS:
    """Connect to the stage, retrying only the 5xx a just-deployed stage/permission answers."""
    url = ctx.stage_url(est["api_endpoint"], _STAGE)
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        status, ws, head = _ws_open(url)
        if ws is not None:
            ctx.on_cleanup(ws.close)
            return ws
        assert status >= 500 and time.monotonic() < deadline, (
            f"the WebSocket upgrade to the {_STAGE} stage answered {status!r}: {head[:200]!r}")
        time.sleep(3)


def _agent_hello(hostname: str) -> str:
    """The registration frame every agent script sends first (flint-agent.sh's shape)."""
    return json.dumps({"action": "agent_connected", "deploymentId": "test-deployment-001",
                       "hostname": hostname, "ip": "127.0.0.1", "agentVersion": "9.0.0",
                       "token": "test-token-123"}, separators=(",", ":"))


def _register(ws, host: str) -> dict:
    """Send the registration until it is answered, and return the reply.
    A fresh ManageConnections grant takes ~12 s to reach the role's sessions; until then the
    handler's callback is denied and the frame lost, so each round re-sends the registration."""
    deadline = time.monotonic() + _PROPAGATION_DEADLINE_S
    while True:
        ws.send(_agent_hello(host))
        frame = ws.recv(10)
        if frame is not None:
            return json.loads(frame)
        assert time.monotonic() < deadline, (
            f"no registration reply within {_PROPAGATION_DEADLINE_S}s of re-sending it")


#: The WebSocket message handler agent-message.js, on the AWS SDK for JavaScript v3 that
#: nodejs22.x bundles (no current Node runtime ships the v2 `aws-sdk`). Its routing
#: carries the fault under test.
_HANDLER_JS = r"""
const { DynamoDBClient } = require('@aws-sdk/client-dynamodb');
const { DynamoDBDocumentClient, PutCommand, GetCommand, UpdateCommand, DeleteCommand, ScanCommand } = require('@aws-sdk/lib-dynamodb');
const { ApiGatewayManagementApiClient, PostToConnectionCommand } = require('@aws-sdk/client-apigatewaymanagementapi');
const dynamodb = DynamoDBDocumentClient.from(new DynamoDBClient({}));

const CONNECTIONS_TABLE = process.env.CONNECTIONS_TABLE_NAME || process.env.WEBSOCKET_CONNECTIONS_TABLE;
const NODES_TABLE = process.env.NODES_TABLE_NAME || process.env.NODES_TABLE;
const DEPLOYMENTS_TABLE = process.env.DEPLOYMENTS_TABLE_NAME || process.env.DEPLOYMENTS_TABLE;

// Helper function to send message to a connection
async function sendToConnection(connectionId, data) {
    const endpoint = process.env.WEBSOCKET_ENDPOINT.replace('wss://', 'https://').replace('ws://', 'http://');
    const apigwManagementApi = new ApiGatewayManagementApiClient({ endpoint });

    try {
        await apigwManagementApi.send(new PostToConnectionCommand({
            ConnectionId: connectionId,
            Data: JSON.stringify(data)
        }));
    } catch (error) {
        console.error('Error sending message:', error);
        if (error.$metadata && error.$metadata.httpStatusCode === 410) {
            console.log('Connection gone, removing from table');
            await dynamodb.send(new DeleteCommand({ TableName: CONNECTIONS_TABLE, Key: { connectionId } }));
        }
        throw error;
    }
}

// Handle agent registration
async function handleAgentRegistration(connectionId, message) {
    console.log('Agent registration:', message);

    const nodeId = Buffer.from(`${message.hostname}-${Date.now()}`).toString('base64').substring(0, 16);
    const timestamp = Date.now();

    await dynamodb.send(new PutCommand({
        TableName: CONNECTIONS_TABLE,
        Item: {
            connectionId,
            type: 'agent',
            nodeId,
            hostname: message.hostname,
            ip: message.ip,
            deploymentId: message.deploymentId,
            agentVersion: message.agentVersion,
            connectedAt: timestamp
        }
    }));

    await dynamodb.send(new PutCommand({
        TableName: NODES_TABLE,
        Item: {
            nodeId,
            hostname: message.hostname,
            ip: message.ip,
            deploymentId: message.deploymentId,
            agentVersion: message.agentVersion,
            status: 'connected',
            lastSeen: timestamp
        }
    }));

    const uiConnections = await dynamodb.send(new ScanCommand({
        TableName: CONNECTIONS_TABLE,
        FilterExpression: '#type = :type',
        ExpressionAttributeNames: { '#type': 'type' },
        ExpressionAttributeValues: { ':type': 'ui' }
    }));

    const notification = {
        type: 'node_discovered',
        nodeId,
        hostname: message.hostname,
        ip: message.ip,
        deploymentId: message.deploymentId,
        agentVersion: message.agentVersion,
        timestamp
    };

    console.log('Notifying UI clients:', notification);

    for (const conn of uiConnections.Items || []) {
        try {
            await sendToConnection(conn.connectionId, notification);
        } catch (error) {
            console.error(`Failed to notify UI ${conn.connectionId}:`, error);
        }
    }

    await sendToConnection(connectionId, {
        type: 'registration_success',
        nodeId,
        message: 'Agent registered successfully'
    });
}

// Handle UI registration
async function handleUIRegistration(connectionId, message) {
    console.log('UI registration:', message);

    await dynamodb.send(new PutCommand({
        TableName: CONNECTIONS_TABLE,
        Item: { connectionId, type: 'ui', userId: message.userId || 'anonymous', connectedAt: Date.now() }
    }));

    const nodes = await dynamodb.send(new ScanCommand({ TableName: NODES_TABLE }));

    await sendToConnection(connectionId, { type: 'nodes_list', nodes: nodes.Items || [] });
}

// Handle heartbeat
async function handleHeartbeat(connectionId, message) {
    console.log('Heartbeat received:', message);

    const connection = await dynamodb.send(new GetCommand({ TableName: CONNECTIONS_TABLE, Key: { connectionId } }));

    if (connection.Item && connection.Item.nodeId) {
        await dynamodb.send(new UpdateCommand({
            TableName: NODES_TABLE,
            Key: { nodeId: connection.Item.nodeId },
            UpdateExpression: 'SET lastSeen = :timestamp',
            ExpressionAttributeValues: { ':timestamp': Date.now() }
        }));
    }

    await sendToConnection(connectionId, { type: 'heartbeat_ack', timestamp: Date.now() });
}

exports.handler = async (event) => {
    console.log('Event:', JSON.stringify(event, null, 2));

    const connectionId = event.requestContext.connectionId;
    const routeKey = event.requestContext.routeKey;

    try {
        if (routeKey === '$connect') {
            console.log('Connection established:', connectionId);
            return { statusCode: 200, body: 'Connected' };
        }

        if (routeKey === '$disconnect') {
            console.log('Connection closed:', connectionId);

            const connection = await dynamodb.send(new GetCommand({ TableName: CONNECTIONS_TABLE, Key: { connectionId } }));

            if (connection.Item && connection.Item.nodeId) {
                await dynamodb.send(new UpdateCommand({
                    TableName: NODES_TABLE,
                    Key: { nodeId: connection.Item.nodeId },
                    UpdateExpression: 'SET #status = :status',
                    ExpressionAttributeNames: { '#status': 'status' },
                    ExpressionAttributeValues: { ':status': 'disconnected' }
                }));
            }

            await dynamodb.send(new DeleteCommand({ TableName: CONNECTIONS_TABLE, Key: { connectionId } }));

            return { statusCode: 200, body: 'Disconnected' };
        }

        const body = JSON.parse(event.body || '{}');
        console.log('Message received:', body);

        switch (body.action) {
            case 'register_ui':
                await handleUIRegistration(connectionId, body);
                break;
            case 'register':
            case 'agent_connected':
                await handleAgentRegistration(connectionId, body);
                break;
            case 'heartbeat':
                await handleHeartbeat(connectionId, body);
                break;
            // message routing
            default:
                console.log('Unknown action:', body.action);
                return { statusCode: 400, body: 'Unknown action' };
        }

        return { statusCode: 200, body: 'Message processed' };
    } catch (error) {
        console.error('Error:', error);
        return { statusCode: 500, body: 'Internal server error' };
    }
};
"""


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
