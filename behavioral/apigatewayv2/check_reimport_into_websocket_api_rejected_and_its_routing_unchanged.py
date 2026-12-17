"""reimport-into-websocket-api-rejected-and-its-routing-unchanged."""
from __future__ import annotations

import json
import ssl
import time

import websocket
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reimport-into-websocket-api-rejected-and-its-routing-unchanged"
GROUP = "import"
SERVICES = ["apigatewayv2"]

_STAGE = "live"
_LABEL = {"sim2real": "reimport-websocket"}


def _definition(title: str) -> str:
    """An OpenAPI 3.0 document with one GET /orders operation and no integration."""
    return json.dumps({
        "openapi": "3.0.1",
        "info": {"title": title, "version": "2"},
        "paths": {"/orders": {"get": {"responses": {"200": {"description": "listed"}}}}},
    })


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    got.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but succeeded: {got!r}")


def _route_keys(agw, api_id: str) -> list[str]:
    keys, token = [], None
    while True:
        page = agw.get_routes(ApiId=api_id, **({"NextToken": token} if token else {}))
        keys.extend(r["RouteKey"] for r in page["Items"])
        token = page.get("NextToken")
        if not token:
            return sorted(keys)


def _deployed(agw, api_id: str, deployment_id: str) -> None:
    """Poll a deployment until DEPLOYED; FAILED or a timeout raises."""
    deadline = time.monotonic() + 90
    while True:
        status = agw.get_deployment(ApiId=api_id, DeploymentId=deployment_id)["DeploymentStatus"]
        if status == "DEPLOYED":
            return
        assert status != "FAILED", f"deployment ended {status!r}"
        assert time.monotonic() < deadline, f"deployment still {status!r} after 90 s"
        time.sleep(2)


def _ssl_options(ctx) -> dict:
    verify = ctx.http_verify
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    if isinstance(verify, str):
        return {"ca_certs": verify}
    return {}


def _exchange(ctx, url: str, message: dict) -> str:
    """Open the stage, send one text frame, return the one reply and close.

    A freshly deployed stage can refuse the upgrade for a few seconds, so the connect is retried.
    """
    last = None
    for attempt in range(10):
        try:
            conn = websocket.create_connection(url, timeout=15, sslopt=_ssl_options(ctx))
            break
        except (websocket.WebSocketException, OSError) as exc:
            last = exc
            time.sleep(min(2 * (attempt + 1), 8))
    else:
        raise AssertionError(f"the stage never accepted a WebSocket connection: {last!r}")
    try:
        conn.send(json.dumps(message))
        return conn.recv()
    finally:
        conn.close()


@tags(
    "axis:rejection",
    "cap:c1",
    "cap:c6",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """ReimportApi of an OpenAPI definition is refused for a WebSocket API, which keeps its routes and
    keeps answering frames as before, while the same definition reimports into an HTTP API.

    Reference: https://docs.aws.amazon.com/apigatewayv2/latest/api-reference/apis-apiid.html
    """
    agw = ctx.client("apigatewayv2")
    body = _definition(ctx.unique_name("sim2real-reimp-doc-"))

    http_api = agw.create_api(
        Name=ctx.unique_name("sim2real-reimp-http-"), ProtocolType="HTTP", Tags=_LABEL
    )
    http_id = http_api["ApiId"]
    ctx.on_cleanup(lambda: agw.delete_api(ApiId=http_id))

    ws_api = agw.create_api(
        Name=ctx.unique_name("sim2real-reimp-ws-"),
        ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.kind",
        Tags=_LABEL,
    )
    ws_id = ws_api["ApiId"]
    ctx.on_cleanup(lambda: agw.delete_api(ApiId=ws_id))

    integ = agw.create_integration(
        ApiId=ws_id,
        IntegrationType="MOCK",
        RequestTemplates={"$default": '{"statusCode": 200}'},
        TemplateSelectionExpression="\\$default",
    )
    agw.create_integration_response(
        ApiId=ws_id,
        IntegrationId=integ["IntegrationId"],
        IntegrationResponseKey="$default",
        TemplateSelectionExpression="\\$default",
        ResponseTemplates={"$default": '{"served": "websocket-mock"}'},
    )
    route = agw.create_route(
        ApiId=ws_id,
        RouteKey="$default",
        Target=f"integrations/{integ['IntegrationId']}",
        RouteResponseSelectionExpression="$default",
    )
    agw.create_route_response(ApiId=ws_id, RouteId=route["RouteId"], RouteResponseKey="$default")
    deployment = agw.create_deployment(ApiId=ws_id)
    _deployed(agw, ws_id, deployment["DeploymentId"])
    agw.create_stage(ApiId=ws_id, StageName=_STAGE, DeploymentId=deployment["DeploymentId"])
    url = ctx.stage_url(ws_api["ApiEndpoint"], _STAGE)

    before = _exchange(ctx, url, {"kind": "anything"})
    assert json.loads(before) == {"served": "websocket-mock"}, (
        f"before the reimport the stage answered {before!r}, expected the mock template"
    )

    reimported = agw.reimport_api(ApiId=http_id, Body=body)
    assert reimported["ProtocolType"] == "HTTP", (
        f"the HTTP API reimported as protocol {reimported['ProtocolType']!r}"
    )
    http_routes = _route_keys(agw, http_id)
    assert http_routes == ["GET /orders"], (
        f"after its reimport the HTTP API has routes {http_routes!r}, expected ['GET /orders']"
    )

    got = _refusal(lambda: agw.reimport_api(ApiId=ws_id, Body=body))
    assert got == ("BadRequestException", "Currently import is only supported for HTTP apis"), (
        f"reimport into a WebSocket API answered {got!r}"
    )

    ws_routes = _route_keys(agw, ws_id)
    assert ws_routes == ["$default"], (
        f"after the refused reimport the WebSocket API has routes {ws_routes!r}, expected ['$default']"
    )
    ws_read = agw.get_api(ApiId=ws_id)
    assert (ws_read["ProtocolType"], ws_read["RouteSelectionExpression"]) == (
        "WEBSOCKET", "$request.body.kind"
    ), (
        "the refused reimport changed the WebSocket API to "
        f"{(ws_read['ProtocolType'], ws_read['RouteSelectionExpression'])!r}"
    )

    after = _exchange(ctx, url, {"kind": "orders"})
    assert json.loads(after) == {"served": "websocket-mock"}, (
        f"after the refused reimport the stage answered {after!r}, expected the mock template"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
