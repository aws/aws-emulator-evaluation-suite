"""websocket-post-to-client-closed-connection-rejected-gone."""
from __future__ import annotations

import importlib.util
import json
import re
import ssl
import time

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "websocket-post-to-client-closed-connection-rejected-gone"
GROUP = "websocket-connections"
SERVICES = ["apigatewayv2"]

_STAGE = "edge"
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
    ws.send('{"op": "id"}')
    op, data = _frame(ws)
    assert op == websocket.ABNF.OPCODE_TEXT, f"the id reply came as opcode {op}, not text"
    conn = json.loads(data)["conn"]
    assert isinstance(conn, str) and _CONNECTION_ID.fullmatch(conn), (
        "$context.connectionId is not a padded base64 token: "
        f"{_shape(conn)}"
    )
    return conn


def _refusal(fn) -> tuple[str, int, str]:
    """(code, HTTP status, message) of the refusal ``fn`` raises; a success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response
        return err["Error"]["Code"], err["ResponseMetadata"]["HTTPStatusCode"], err["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c6", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """Once a client closes its socket, PostToConnection, GetConnection and DeleteConnection on
    that connection are refused GoneException (410), while a sibling still-open connection on the
    same stage keeps receiving posts.
    """
    missing = [m for m in ("websocket",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    import websocket
    agw = ctx.client("apigatewayv2")
    api = agw.create_api(
        Name=ctx.unique_name("sim2real-ws-gone-"),
        ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.op",
        Tags={"sim2real": CHECK},
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    _mock_route(agw, api_id, "id", '{"conn":"$context.connectionId"}')
    _deploy(ctx, agw, api_id, _STAGE)

    url = ctx.stage_url(api["ApiEndpoint"], _STAGE)
    leaving = _connect(ctx, url)
    ctx.on_cleanup(lambda: _close(leaving))
    staying = _connect(ctx, url)
    ctx.on_cleanup(lambda: _close(staying))
    leaving_id, staying_id = _identify(leaving), _identify(staying)
    mgmt = ctx.client("apigatewaymanagementapi",
                      endpoint_url=ctx.stage_url(api["ApiEndpoint"], _STAGE, management=True))

    mgmt.post_to_connection(ConnectionId=leaving_id, Data=b"before-close")
    got = _frame(leaving)
    assert got == (websocket.ABNF.OPCODE_TEXT, b"before-close"), f"the open socket got {got!r}"

    leaving.close()
    cap_s = 60.0
    timeout_s = _budget_s(ctx, cap_s, 60.0)
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            mgmt.get_connection(ConnectionId=leaving_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "GoneException":
                break
            raise
        if time.monotonic() >= deadline and timeout_s < cap_s:
            raise TimeoutError(
                "GetConnection still reports the closed connection: the run budget ended first; "
                "not graded"
            )
        assert time.monotonic() < deadline, "GetConnection still reports the closed connection after 60 s"
        time.sleep(1)

    post = _refusal(lambda: mgmt.post_to_connection(ConnectionId=leaving_id, Data=b"after-close"))
    get = _refusal(lambda: mgmt.get_connection(ConnectionId=leaving_id))
    delete = _refusal(lambda: mgmt.delete_connection(ConnectionId=leaving_id))
    # The 410 for a closed connection carries no message body.
    for call, got in (("PostToConnection", post), ("GetConnection", get), ("DeleteConnection", delete)):
        assert got == ("GoneException", 410, ""), (
            f"{call} on a client-closed connection must be GoneException/410 with no message, got {got!r}"
        )

    mgmt.post_to_connection(ConnectionId=staying_id, Data=b"after-close")
    got = _frame(staying)
    assert got == (websocket.ABNF.OPCODE_TEXT, b"after-close"), (
        f"the still-open connection must keep receiving posts, got {got!r}"
    )
    live = mgmt.get_connection(ConnectionId=staying_id)
    assert live["LastActiveAt"] >= live["ConnectedAt"], f"GetConnection on the open socket gave {live!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
