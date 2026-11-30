"""websocket-nested-route-selection-expression-dispatches-each-frame."""
from __future__ import annotations

import importlib.util
import json
import re
import ssl
import time

from botocore.exceptions import ClientError

from fidelity_tests_runner import RequiredToolMissing

from behavioral_harness import tags

CHECK = "websocket-nested-route-selection-expression-dispatches-each-frame"
GROUP = "websocket-routing"
SERVICES = ["apigatewayv2"]

_STAGE = "live"
_REPLY = '{"handledBy":"$context.routeKey","conn":"$context.connectionId"}'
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


@tags("axis:happy-path", "cap:c6", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A WebSocket API selecting routes by a nested body path sends each frame to the route its
    value names, exact and case-sensitive; any other value, a top-level twin of the key and a
    non-JSON frame all fall to $default.
    """
    missing = [m for m in ("websocket",) if importlib.util.find_spec(m) is None]
    if missing:
        raise RequiredToolMissing(missing, "module")
    import websocket
    agw = ctx.client("apigatewayv2")
    api = agw.create_api(
        Name=ctx.unique_name("sim2real-ws-route-"),
        ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.meta.kind",
        Tags={"sim2real": CHECK},
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    for key in ("order.created", "order.cancelled", "$default"):
        _mock_route(agw, api_id, key, _REPLY)
    _deploy(ctx, agw, api_id, _STAGE)

    ws = _connect(ctx, ctx.stage_url(api["ApiEndpoint"], _STAGE))
    ctx.on_cleanup(lambda: _close(ws))

    frames = [
        ('{"meta": {"kind": "order.created"}, "id": 1}', "order.created"),
        ('{"meta": {"kind": "order.cancelled"}, "id": 2}', "order.cancelled"),
        ('{"meta": {"kind": "Order.Created"}, "id": 3}', "$default"),
        ('{"meta": {"kind": "order.created "}, "id": 4}', "$default"),
        ('{"kind": "order.created", "id": 5}', "$default"),
        ("order.created", "$default"),
    ]
    connections = set()
    for sent, want in frames:
        ws.send(sent)
        op, data = _frame(ws)
        assert op == websocket.ABNF.OPCODE_TEXT, f"the reply to {sent!r} came as opcode {op}, not text"
        reply = json.loads(data)
        assert reply["handledBy"] == want, (
            f"the frame {sent!r} was handled by {reply['handledBy']!r}, expected {want!r}"
        )
        conn = reply["conn"]
        assert isinstance(conn, str) and _CONNECTION_ID.fullmatch(conn), (
            f"$context.connectionId in the reply to {sent!r} is not a padded base64 token: "
            f"{_shape(conn)}"
        )
        connections.add(conn)
    assert len(connections) == 1, f"one socket must keep one connection id, got {len(connections)}"

    routes = {r["RouteKey"] for r in agw.get_routes(ApiId=api_id)["Items"]}
    assert routes == {"order.created", "order.cancelled", "$default"}, f"GetRoutes lists {sorted(routes)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
