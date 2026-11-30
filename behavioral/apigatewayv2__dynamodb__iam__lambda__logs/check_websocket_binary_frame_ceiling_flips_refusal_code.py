"""websocket-binary-frame-ceiling-flips-refusal-code."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import socket
import ssl
import struct
import time
import zipfile
from io import BytesIO
from urllib.parse import urlparse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-binary-frame-ceiling-flips-refusal-code"
GROUP = "websocket-frame-limits"
SERVICES = ["apigatewayv2", "dynamodb", "iam", "lambda", "logs"]

#: The documented per-frame ceiling for a client-to-server WebSocket message.
#: Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/limits.html
_CEILING = 32768

_CLOSE_BINARY_REFUSED = (1003, "Binary is not supported")
_CLOSE_OVERSIZE = (1009, f"Max frame length of {_CEILING} has been exceeded.")

_PREFIX = "sim2real-behav-wsceil-"


def _name(ctx, kind: str) -> str:
    return ctx.unique_name(f"{_PREFIX}{kind}-")


def _create_table(ctx) -> dict:
    ddb = ctx.client("dynamodb")
    table_name = _name(ctx, "tbl")
    created = ddb.create_table(
        TableName=table_name,
        AttributeDefinitions=[{"AttributeName": "digest", "AttributeType": "S"}],
        KeySchema=[{"AttributeName": "digest", "KeyType": "HASH"}],
        BillingMode="PAY_PER_REQUEST",
        Tags=[{"Key": "sim2real", "Value": "websocket-binary-frame-ceiling"}],
    )
    ctx.on_cleanup(lambda: ddb.delete_table(TableName=table_name))
    ddb.get_waiter("table_exists").wait(TableName=table_name, WaiterConfig={"Delay": 2, "MaxAttempts": 150})
    return {"name": table_name, "arn": created["TableDescription"]["TableArn"]}


def _delete_role(ctx, role_name: str) -> None:
    iam = ctx.client("iam")
    try:
        iam.delete_role_policy(RoleName=role_name, PolicyName="inline")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
    try:
        iam.delete_role(RoleName=role_name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _create_role(ctx, table_arn: str) -> str:
    iam = ctx.client("iam")
    role_name = _name(ctx, "role")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}
        ],
    }
    role = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(trust))["Role"]
    ctx.on_cleanup(lambda: _delete_role(ctx, role_name))
    inline = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"],
                "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:*",
            },
            {"Effect": "Allow", "Action": "dynamodb:PutItem", "Resource": table_arn},
        ],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="inline", PolicyDocument=json.dumps(inline))
    return role["Arn"]


#: Records one row per distinct payload digest, so "did this exact frame reach the backend"
#: is a single-key read rather than a scan over every event the connection generated, and one
#: row per $disconnect keyed by its connection id, the per-connection barrier.
_HANDLER_SOURCE = (
    "import base64, hashlib, os\n"
    "import boto3\n"
    "_ddb = boto3.client('dynamodb')\n"
    "_table = os.environ['TABLE_NAME']\n"
    "def handler(event, context):\n"
    "    rc = event.get('requestContext') or {}\n"
    "    conn = rc.get('connectionId') or ''\n"
    "    if rc.get('routeKey') == '$connect':\n"
    "        return {'statusCode': 200}\n"
    "    if rc.get('routeKey') == '$disconnect':\n"
    "        _ddb.put_item(TableName=_table, Item={\n"
    "            'digest': {'S': 'disconnect:' + conn}, 'kind': {'S': 'DISCONNECT'},\n"
    "        })\n"
    "        return {'statusCode': 200}\n"
    "    body = event.get('body') or ''\n"
    "    is_binary = bool(event.get('isBase64Encoded'))\n"
    "    raw = base64.b64decode(body) if is_binary else body.encode('utf-8')\n"
    "    digest = hashlib.sha256(raw).hexdigest()\n"
    "    _ddb.put_item(TableName=_table, Item={\n"
    "        'digest': {'S': digest},\n"
    "        'kind': {'S': 'BIN' if is_binary else 'TXT'},\n"
    "        'len': {'N': str(len(raw))},\n"
    "        'conn': {'S': conn},\n"
    "    })\n"
    "    return {'statusCode': 200}\n"
)


def _lambda_zip() -> bytes:
    buf = BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("handler.py", _HANDLER_SOURCE)
    return buf.getvalue()


def _create_function(ctx, role_arn: str, table_name: str) -> dict:
    lam = ctx.client("lambda")
    fn_name = _name(ctx, "fn")
    logs = ctx.client("logs")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{fn_name}"))
    deadline = time.monotonic() + 90.0
    last_error = None
    created = None
    while time.monotonic() < deadline:
        try:
            created = lam.create_function(
                FunctionName=fn_name,
                Runtime="python3.12",
                Role=role_arn,
                Handler="handler.handler",
                Code={"ZipFile": _lambda_zip()},
                Timeout=10,
                Environment={"Variables": {"TABLE_NAME": table_name}},
            )
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException":
                raise
            last_error = exc
            time.sleep(3.0)
    if created is None:
        raise AssertionError(f"the execution role never became assumable: {last_error!r}")
    ctx.on_cleanup(lambda: lam.delete_function(FunctionName=fn_name))
    deadline = time.monotonic() + 60.0
    while time.monotonic() < deadline:
        if lam.get_function_configuration(FunctionName=fn_name)["State"] == "Active":
            break
        time.sleep(2.0)
    else:
        raise AssertionError(f"lambda function {fn_name} never reached state Active")
    return {"arn": created["FunctionArn"], "name": fn_name}


def _reap_log_group(logs, name: str, *, reads: int = 3, interval_s: float = 5.0, budget_s: float = 180.0) -> None:
    """A buffered invocation can flush after delete_log_group and recreate the group, so one
    delete is one round; keep deleting until several consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    clean_reads = 0
    while clean_reads < reads:
        found = any(
            g["logGroupName"] == name
            for g in logs.describe_log_groups(logGroupNamePrefix=name).get("logGroups", [])
        )
        if found:
            clean_reads = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean_reads += 1
        if clean_reads < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing after delete for {budget_s}s")
            time.sleep(interval_s)


def _wait_deployment_deployed(ctx, api_id: str, deployment_id: str, timeout_s: float = 30.0) -> None:
    v2 = ctx.client("apigatewayv2")
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        if v2.get_deployment(ApiId=api_id, DeploymentId=deployment_id)["DeploymentStatus"] == "DEPLOYED":
            return
        time.sleep(2.0)
    raise AssertionError(f"deployment {deployment_id} of api {api_id} never reached DEPLOYED")


def _create_ws_api(ctx, lambda_arn: str, fn_name: str) -> dict:
    v2 = ctx.client("apigatewayv2")
    api = v2.create_api(
        Name=_name(ctx, "api"),
        ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.action",
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(lambda: v2.delete_api(ApiId=api_id))
    integration_id = v2.create_integration(
        ApiId=api_id,
        IntegrationType="AWS_PROXY",
        IntegrationUri=(
            f"arn:aws:apigateway:{ctx.region}:lambda:path/2015-03-31/functions/{lambda_arn}/invocations"
        ),
        IntegrationMethod="POST",
    )["IntegrationId"]
    v2.create_route(ApiId=api_id, RouteKey="$connect", Target=f"integrations/{integration_id}")
    v2.create_route(ApiId=api_id, RouteKey="$default", Target=f"integrations/{integration_id}")
    v2.create_route(ApiId=api_id, RouteKey="$disconnect", Target=f"integrations/{integration_id}")
    ctx.client("lambda").add_permission(
        FunctionName=fn_name,
        StatementId="invoke-from-apigatewayv2",
        Action="lambda:InvokeFunction",
        Principal="apigateway.amazonaws.com",
        SourceArn=f"arn:aws:execute-api:{ctx.region}:{ctx.account}:{api_id}/*/*",
    )
    deployment_id = v2.create_deployment(ApiId=api_id)["DeploymentId"]
    _wait_deployment_deployed(ctx, api_id, deployment_id)
    stage = "live"
    v2.create_stage(ApiId=api_id, StageName=stage, DeploymentId=deployment_id)
    ctx.on_cleanup(lambda: v2.delete_stage(ApiId=api_id, StageName=stage))
    return {"wss_url": ctx.stage_url(api["ApiEndpoint"], stage)}


def _setup(ctx) -> dict:
    table = _create_table(ctx)
    role_arn = _create_role(ctx, table["arn"])
    fn = _create_function(ctx, role_arn, table["name"])
    api = _create_ws_api(ctx, fn["arn"], fn["name"])
    api["table_name"] = table["name"]
    return api


class _WebSocketClient:
    """A minimal RFC 6455 client over a plain socket; no extensions, no fragmentation."""

    def __init__(self, sock) -> None:
        self._sock = sock
        self._buffer = b""
        self.closed = False

    def _read(self, count: int, deadline: float) -> bytes:
        while len(self._buffer) < count:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError("timed out reading a websocket frame")
            self._sock.settimeout(left)
            chunk = self._sock.recv(65536)
            if not chunk:
                self.closed = True
                raise ConnectionError("the websocket connection closed while a frame was expected")
            self._buffer += chunk
        head, self._buffer = self._buffer[:count], self._buffer[count:]
        return head

    def recv(self, timeout_s: float = 20.0):
        deadline = time.monotonic() + timeout_s
        while True:
            first_two = self._read(2, deadline)
            opcode = first_two[0] & 0x0F
            masked = bool(first_two[1] & 0x80)
            length = first_two[1] & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._read(2, deadline))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._read(8, deadline))[0]
            mask = self._read(4, deadline) if masked else b""
            payload = self._read(length, deadline) if length else b""
            if masked:
                payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
            if opcode == 0x8:
                self.closed = True
                return opcode, payload
            if opcode == 0x9:  # ping: answer with a pong and keep waiting
                self._send(0xA, payload)
                continue
            if opcode == 0xA:  # unsolicited pong: ignore
                continue
            return opcode, payload

    def _send(self, opcode: int, payload: bytes) -> None:
        mask = os.urandom(4)
        masked_payload = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
        n = len(payload)
        header = bytes([0x80 | opcode])
        if n < 126:
            header += bytes([0x80 | n])
        elif n < 65536:
            header += bytes([0x80 | 126]) + struct.pack("!H", n)
        else:
            header += bytes([0x80 | 127]) + struct.pack("!Q", n)
        self._sock.sendall(header + mask + masked_payload)

    def send_text(self, text: str) -> None:
        self._send(0x1, text.encode("utf-8"))

    def send_binary(self, data: bytes) -> None:
        self._send(0x2, data)

    def close(self) -> None:
        if self.closed:
            return
        self.closed = True
        try:
            self._send(0x8, struct.pack("!H", 1000))
        except OSError:
            pass
        try:
            self._sock.close()
        except OSError:
            pass


def _connect(wss_url: str) -> _WebSocketClient:
    parsed = urlparse(wss_url)
    port = parsed.port or 443
    raw = socket.create_connection((parsed.hostname, port), timeout=20)
    sock = ssl.create_default_context().wrap_socket(raw, server_hostname=parsed.hostname)
    key = base64.b64encode(os.urandom(16)).decode()
    request = (
        f"GET {parsed.path or '/'} HTTP/1.1\r\n"
        f"Host: {parsed.hostname}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n\r\n"
    )
    sock.sendall(request.encode())
    sock.settimeout(20)
    response = b""
    while b"\r\n\r\n" not in response:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("the websocket handshake connection closed before the headers finished")
        response += chunk
    head, _, leftover = response.partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n", 1)[0]
    if b" 101 " not in status_line:
        sock.close()
        raise ConnectionError(f"the websocket handshake was refused: {status_line!r}")
    client = _WebSocketClient(sock)
    client._buffer = leftover
    return client


def _connect_once_stage_is_ready(wss_url: str, *, timeout_s: float = 90.0) -> _WebSocketClient:
    """A newly deployed stage can refuse the handshake for a short window after creation;
    retry the handshake itself (never a bare sleep) until it upgrades or the budget runs out."""
    deadline = time.monotonic() + timeout_s
    last_error: Exception | None = None
    while time.monotonic() < deadline:
        try:
            return _connect(wss_url)
        except (ConnectionError, OSError) as exc:
            last_error = exc
            time.sleep(3.0)
    raise AssertionError(f"the websocket stage never accepted a handshake within {timeout_s}s: {last_error!r}")


def _poll_until(probe, is_ready, *, timeout_s: float, interval_s: float = 2.0, description: str):
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if is_ready(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} did not happen within {timeout_s}s; last seen {last!r}")


def _row_for(ctx, table_name: str, raw_payload: bytes):
    digest = hashlib.sha256(raw_payload).hexdigest()
    got = ctx.client("dynamodb").get_item(
        TableName=table_name, Key={"digest": {"S": digest}}, ConsistentRead=True
    )
    return got.get("Item")


def _disconnect_row(ctx, table_name: str, connection_id: str):
    got = ctx.client("dynamodb").get_item(
        TableName=table_name, Key={"digest": {"S": f"disconnect:{connection_id}"}}, ConsistentRead=True
    )
    return got.get("Item")


def _expect_close(client: _WebSocketClient, expected: tuple[int, str], *, what: str) -> None:
    opcode, payload = client.recv(timeout_s=20.0)
    assert opcode == 0x8, f"{what}: expected a close frame (opcode 0x8), got opcode {opcode:#x}"
    code = struct.unpack("!H", payload[:2])[0] if len(payload) >= 2 else None
    reason = payload[2:].decode("utf-8", "replace")
    expected_code, expected_reason = expected
    assert code == expected_code, f"{what}: expected close code {expected_code}, got {code!r} ({reason!r})"
    assert reason == expected_reason, f"{what}: expected close reason {expected_reason!r}, got {reason!r}"
    assert client.closed, f"{what}: the client-side state should show the connection closed"


@tags(
    "axis:rejection",
    "cap:c3",
    "cap:c6",
    "concern:data-plane",
    "concern:e2e",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A 32768-byte BINARY frame closes with 1003 "Binary is not supported"; one byte heavier
    it closes with 1009 instead, naming the 32768 ceiling. A 32768-byte TEXT frame reaches the
    Lambda backend; neither binary frame does by the $disconnect of the connection that sent it.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/limits.html
    """
    stack = _setup(ctx)
    table_name = stack["table_name"]

    control_a = f"sim2real-wsceil-control-a-{ctx.unique_name('')}".encode()
    assert len(control_a) <= _CEILING, "the control payload built above must fit under the ceiling"
    binary_at_ceiling = os.urandom(_CEILING)
    binary_over_ceiling = os.urandom(_CEILING + 1)
    control_b = f"sim2real-wsceil-control-b-{ctx.unique_name('')}".encode()
    text_marker = ctx.unique_name("sim2real-wsceil-txt-")
    text_at_ceiling = text_marker + "t" * (_CEILING - len(text_marker))
    assert len(text_at_ceiling) == _CEILING, (
        f"the ceiling-sized text payload came out {len(text_at_ceiling)} bytes, wanted {_CEILING}"
    )

    def _refuse_then_barrier(control: bytes, refused: bytes, expected: tuple[int, str], what: str) -> None:
        conn = _connect_once_stage_is_ready(stack["wss_url"])
        ctx.on_cleanup(conn.close)
        conn.send_text(control.decode())
        control_row = _poll_until(
            lambda: _row_for(ctx, table_name, control),
            lambda row: row is not None,
            timeout_s=60.0,
            description=f"the control frame ahead of {what} reaching the Lambda backend",
        )
        connection_id = control_row["conn"]["S"]
        assert connection_id, f"expected the control row to name its connection id, got {control_row!r}"
        conn.send_binary(refused)
        _expect_close(conn, expected, what=what)
        # Barrier on the same connection: its $disconnect event follows the refusal, so the
        # refused frame's row is read only once that connection is over, never after a timed window.
        _poll_until(
            lambda: _disconnect_row(ctx, table_name, connection_id),
            lambda row: row is not None,
            timeout_s=60.0,
            description=f"the $disconnect event of the connection that sent {what}",
        )
        leaked = _row_for(ctx, table_name, refused)
        assert leaked is None, f"the refused {what} reached the backend anyway: {leaked!r}"

    _refuse_then_barrier(control_a, binary_at_ceiling, _CLOSE_BINARY_REFUSED, "a 32768-byte binary frame")
    _refuse_then_barrier(control_b, binary_over_ceiling, _CLOSE_OVERSIZE, "a 32769-byte binary frame")

    conn_c = _connect_once_stage_is_ready(stack["wss_url"])
    ctx.on_cleanup(conn_c.close)
    conn_c.send_text(text_at_ceiling)
    row = _poll_until(
        lambda: _row_for(ctx, table_name, text_at_ceiling.encode()),
        lambda row: row is not None,
        timeout_s=90.0,
        description="the 32768-byte text frame reaching the Lambda backend",
    )
    assert row["kind"]["S"] == "TXT", f"expected the ceiling-sized frame recorded as TXT, got {row!r}"
    assert row["len"]["N"] == str(_CEILING), f"expected a recorded length of {_CEILING}, got {row!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
