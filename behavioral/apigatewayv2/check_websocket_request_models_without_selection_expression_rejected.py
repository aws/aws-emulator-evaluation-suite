"""websocket-request-models-without-selection-expression-rejected."""

from __future__ import annotations

import json
import ssl
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-request-models-without-selection-expression-rejected"
GROUP = "websocket-validation"
SERVICES = ["apigatewayv2"]

_TAGS = {"sim2real": CHECK}
_STAGE = "main"
_ROUTE = "order"
_REFUSAL = (
    "BadRequestException",
    "A model selection expression is empty, yet request models were provided. "
    "Please nullify both or provide at least a model selection expression",
)

# A body is valid only when "qty" is an integer of at least 1.
_ORDER = {
    "$schema": "http://json-schema.org/draft-04/schema#",
    "type": "object",
    "required": ["qty"],
    "properties": {"qty": {"type": "integer", "minimum": 1}},
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success fails the check, naming it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _budget(ctx, cap: float) -> float:
    left = ctx.time_left()
    return cap if left is None else max(10.0, min(cap, left - 60))


def _tls(ctx) -> dict:
    verify = ctx.http_verify
    if verify is False:
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}
    if isinstance(verify, str):
        return {"ca_certs": verify}
    return {}


def _route_keys(gw, api_id: str) -> set:
    keys, token = set(), None
    while True:
        page = gw.get_routes(ApiId=api_id, **({"NextToken": token} if token else {}))
        keys.update(r["RouteKey"] for r in page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return keys


def _deploy(ctx, gw, api_id: str) -> None:
    """Create the stage, deploy the API to it and wait until the deployment is DEPLOYED."""
    gw.create_stage(ApiId=api_id, StageName=_STAGE, Tags=_TAGS)
    dep = gw.create_deployment(ApiId=api_id, StageName=_STAGE)["DeploymentId"]
    deadline = time.monotonic() + _budget(ctx, 60)
    while True:
        status = gw.get_deployment(ApiId=api_id, DeploymentId=dep)["DeploymentStatus"]
        if status != "PENDING":
            break
        assert time.monotonic() < deadline, f"deployment {status!r} never left PENDING"
        time.sleep(2)
    assert status == "DEPLOYED", f"the deployment ended {status!r}, expected DEPLOYED"


def _socket(ctx, url: str):
    """A connection to the stage, retried while the stage starts serving."""
    import websocket

    deadline = time.monotonic() + _budget(ctx, 90)
    attempt = 0
    while True:
        attempt += 1
        try:
            return websocket.create_connection(url, timeout=15, sslopt=_tls(ctx))
        except (websocket.WebSocketException, OSError) as exc:
            if attempt >= 10 or time.monotonic() > deadline:
                raise AssertionError(f"the stage never accepted an upgrade: {exc!r}") from exc
            time.sleep(min(2 * attempt, 8))


def _serving_socket(ctx, url: str, message: dict, served: dict):
    """A fresh socket per attempt until ``message`` is answered ``served``, as a new deployment
    reaches the stage's connections shortly after it reads DEPLOYED; returns that open socket."""
    import websocket

    deadline = time.monotonic() + _budget(ctx, 90)
    last = None
    for _ in range(10):
        ws = _socket(ctx, url)
        try:
            ws.send(json.dumps(message))
            last = ws.recv()
        except websocket.WebSocketException as exc:
            last = repr(exc)
        try:
            if json.loads(last) == served:
                return ws
        except (TypeError, ValueError):
            pass
        ws.close()
        if time.monotonic() > deadline:
            break
        time.sleep(2)
    raise AssertionError(f"a body meeting the model was never served {served!r}; last {last!r}")


@tags(
    "axis:rejection",
    "cap:c1",
    "cap:c6",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """CreateRoute refuses WebSocket request models given without a model selection expression and
    creates no route; with the expression the same route is created and validates bodies at the stage.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/websocket-api-request-validation.html
    """
    gw = ctx.client("apigatewayv2")

    api = gw.create_api(
        Name=ctx.unique_name("sim2real-wsmodelexpr-"),
        ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.action",
        Tags=_TAGS,
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: gw.delete_api(ApiId=api_id), "NotFoundException"))

    gw.create_model(
        ApiId=api_id, Name="OrderBody", ContentType="application/json", Schema=json.dumps(_ORDER)
    )
    mock = gw.create_integration(
        ApiId=api_id,
        IntegrationType="MOCK",
        RequestTemplates={"$default": '{"statusCode": 200}'},
        TemplateSelectionExpression="\\$default",
    )["IntegrationId"]
    gw.create_integration_response(
        ApiId=api_id,
        IntegrationId=mock,
        IntegrationResponseKey="$default",
        ResponseTemplates={"$default": '{"accepted": "$context.routeKey"}'},
        TemplateSelectionExpression="\\$default",
    )
    route = {
        "ApiId": api_id,
        "RouteKey": _ROUTE,
        "Target": f"integrations/{mock}",
        "RequestModels": {"$default": "OrderBody"},
        "RouteResponseSelectionExpression": "$default",
    }

    got = _refusal(lambda: gw.create_route(**route))
    assert got == _REFUSAL, f"request models without a selection expression were answered {got!r}"
    keys = _route_keys(gw, api_id)
    assert _ROUTE not in keys, f"the refused CreateRoute left a route behind: {sorted(keys)!r}"

    route_id = gw.create_route(**route, ModelSelectionExpression="$request.body.kind")["RouteId"]
    gw.create_route_response(ApiId=api_id, RouteId=route_id, RouteResponseKey="$default")
    keys = _route_keys(gw, api_id)
    assert _ROUTE in keys, f"the route created with its expression is not listed: {sorted(keys)!r}"
    _deploy(ctx, gw, api_id)

    url = ctx.stage_url(api["ApiEndpoint"], _STAGE)
    ws = _serving_socket(ctx, url, {"action": _ROUTE, "qty": 3}, {"accepted": _ROUTE})
    try:
        ws.send(json.dumps({"action": _ROUTE, "qty": 0}))
        refused = json.loads(ws.recv())
    finally:
        ws.close()
    assert refused.get("message") == "Invalid request body", f"a body with qty 0 got {refused!r}"
    assert "accepted" not in refused, f"the refused body reached the integration: {refused!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
