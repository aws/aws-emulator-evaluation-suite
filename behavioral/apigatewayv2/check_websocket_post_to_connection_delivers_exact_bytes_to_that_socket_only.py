"""websocket-post-to-connection-delivers-exact-bytes-to-that-socket-only."""
from __future__ import annotations

import importlib.util
import datetime
import ipaddress
import json
import re
import ssl
import time

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "websocket-post-to-connection-delivers-exact-bytes-to-that-socket-only"
GROUP = "websocket-connections"
SERVICES = ["apigatewayv2"]

_STAGE = "push"
_WHOAMI = '{"op": "whoami"}'
# A connection id is a padded base64 token, its length a multiple of four.
_CONNECTION_ID = re.compile(r"(?=(?:.{4}){3,16}$)[A-Za-z0-9+/_-]+={0,2}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _mock_route(agw, api_id: str, route_key: str, reply: str) -> None:
    """A two-way route whose MOCK integration answers the sender with ``reply``."""
    integ = agw.create_integration(
        ApiId=api_id, IntegrationType="MOCK",
        RequestTemplates={"$default": '{"statusCode": 200}'},
        TemplateSelectionExpression="\\$default",
    )["IntegrationId"]
    agw.create_integration_response(
        ApiId=api_id, IntegrationId=integ, IntegrationResponseKey="$default",
        ResponseTemplates={"$default": reply}, TemplateSelectionExpression="\\$default",
    )
    route = agw.create_route(ApiId=api_id, RouteKey=route_key, Target=f"integrations/{integ}",
                             RouteResponseSelectionExpression="$default")
    agw.create_route_response(ApiId=api_id, RouteId=route["RouteId"], RouteResponseKey="$default")


def _deploy(ctx, agw, api_id: str, stage: str) -> None:
    agw.create_stage(ApiId=api_id, StageName=stage, Tags={"sim2real": CHECK})
    dep = agw.create_deployment(ApiId=api_id, StageName=stage)["DeploymentId"]
    deadline = time.monotonic() + 90
    while True:
        status = agw.get_deployment(ApiId=api_id, DeploymentId=dep)["DeploymentStatus"]
        if status in ("DEPLOYED", "FAILED"):
            break
        assert time.monotonic() < deadline, f"the deployment stayed {status!r} for 90 s"
        time.sleep(2)
    assert status == "DEPLOYED", f"the deployment ended {status!r}, expected DEPLOYED"


def _shape(value) -> str:
    """The id with letters as a, digits as 9 and other characters kept: its shape, not its value."""
    if not isinstance(value, str):
        return type(value).__name__
    return "".join("a" if c.isalpha() else "9" if c.isdigit() else c for c in value)


def _sslopt(ctx) -> dict:
    verify = ctx.http_verify
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    if isinstance(verify, str):
        return {"ca_certs": verify}
    return {}


def _budget_s(ctx, cap_s: float, reserve_s: float) -> float:
    """A wait's timeout: ``cap_s``, cut to the time left less ``reserve_s`` but not below half."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, max(left - reserve_s, left / 2)))


def _connect(ctx, url: str):
    """Open a WebSocket to the stage, retrying while the new stage's endpoint settles."""
    import websocket
    cap_s = 90.0
    timeout_s = _budget_s(ctx, cap_s, 60.0)
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return websocket.create_connection(url, timeout=15, sslopt=_sslopt(ctx))
        except (websocket.WebSocketException, OSError) as exc:
            if time.monotonic() > deadline:
                if timeout_s < cap_s:
                    raise TimeoutError(
                        f"the WebSocket handshake to the stage never succeeded: {exc!r}: "
                        "the run budget ended first; not graded"
                    ) from exc
                raise AssertionError(f"the WebSocket handshake to the stage never succeeded: {exc!r}")
            time.sleep(2)


def _close(ws) -> None:
    if ws.connected:
        ws.close()


def _frame(ws) -> tuple[int, bytes]:
    """The next data frame as (opcode, payload)."""
    import websocket
    while True:
        op, data = ws.recv_data(control_frame=True)
        if op in (websocket.ABNF.OPCODE_PING, websocket.ABNF.OPCODE_PONG):
            continue
        return op, data


def _identify(ws) -> str:
    import websocket
    ws.send(_WHOAMI)
    op, data = _frame(ws)
    assert op == websocket.ABNF.OPCODE_TEXT, f"the whoami reply came as opcode {op}, not text"
    conn = json.loads(data)["conn"]
    assert isinstance(conn, str) and _CONNECTION_ID.fullmatch(conn), (
        "$context.connectionId is not a padded base64 token: "
        f"{_shape(conn)}"
    )
    return conn


@tags("axis:happy-path", "cap:c6", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """PostToConnection delivers its Data to the one socket it names, byte for byte, as the
    next frame; GetConnection on each socket reports a connection opened while that socket was.
    """
    missing = [m for m in ("websocket",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    import websocket
    agw = ctx.client("apigatewayv2")
    api = agw.create_api(
        Name=ctx.unique_name("sim2real-ws-push-"),
        ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.op",
        Tags={"sim2real": CHECK},
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    _mock_route(agw, api_id, "whoami", '{"conn":"$context.connectionId"}')
    _deploy(ctx, agw, api_id, _STAGE)

    url = ctx.stage_url(api["ApiEndpoint"], _STAGE)
    opening = datetime.datetime.now(datetime.timezone.utc)
    first = _connect(ctx, url)
    ctx.on_cleanup(lambda: _close(first))
    second = _connect(ctx, url)
    ctx.on_cleanup(lambda: _close(second))
    opened = datetime.datetime.now(datetime.timezone.utc)
    first_id, second_id = _identify(first), _identify(second)
    assert first_id != second_id, "two sockets must get two connection ids"

    mgmt = ctx.client("apigatewaymanagementapi",
                      endpoint_url=ctx.stage_url(api["ApiEndpoint"], _STAGE, management=True))
    text = "café ☃ résumé #41".encode()
    raw = bytes([0x00, 0xFF, 0x10, 0x80, 0x7F])

    mgmt.post_to_connection(ConnectionId=first_id, Data=text)
    op, data = _frame(first)
    assert (op, data) == (websocket.ABNF.OPCODE_TEXT, text), (
        f"a UTF-8 post must arrive as one text frame of the same bytes, got opcode {op} {data!r}"
    )

    # Data is always sent as a text frame, so each byte that is not UTF-8 arrives as U+FFFD.
    mgmt.post_to_connection(ConnectionId=first_id, Data=raw)
    op, data = _frame(first)
    expected = raw.decode("utf-8", errors="replace").encode()
    assert (op, data) == (websocket.ABNF.OPCODE_TEXT, expected), (
        f"a non-UTF-8 post must arrive as text with U+FFFD per invalid byte {expected!r}, "
        f"got opcode {op} {data!r}"
    )

    # Both posts to the first socket were delivered already, so its first frame shows whether
    # either of them also reached the second socket.
    marker = b"for-the-second-socket"
    mgmt.post_to_connection(ConnectionId=second_id, Data=marker)
    got = _frame(second)
    assert got == (websocket.ABNF.OPCODE_TEXT, marker), (
        f"the second socket's first frame was {got!r}, not its own post"
    )

    # Each connection's record must date from the window in which the sockets were opened.
    slack = datetime.timedelta(seconds=60)
    records = {}
    for name, conn_id in (("first", first_id), ("second", second_id)):
        conn = mgmt.get_connection(ConnectionId=conn_id)
        ipaddress.ip_address(conn["Identity"]["SourceIp"])
        assert opening - slack <= conn["ConnectedAt"] <= opened + slack, (
            f"GetConnection on the {name} socket reports ConnectedAt {conn['ConnectedAt']!r}, "
            f"outside the window {opening!r} to {opened!r} in which it was opened"
        )
        assert conn["LastActiveAt"] >= conn["ConnectedAt"], (
            f"LastActiveAt {conn['LastActiveAt']!r} precedes ConnectedAt {conn['ConnectedAt']!r}"
        )
        records[name] = conn["ConnectedAt"]
    assert records["first"] <= records["second"], (
        f"the first socket, opened before the second, reports ConnectedAt {records['first']!r} "
        f"after the second's {records['second']!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
