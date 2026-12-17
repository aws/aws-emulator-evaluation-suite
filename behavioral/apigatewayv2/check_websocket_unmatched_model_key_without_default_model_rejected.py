"""websocket-unmatched-model-key-without-default-model-rejected."""

from __future__ import annotations

import json
import ssl
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-unmatched-model-key-without-default-model-rejected"
GROUP = "websocket-validation"
SERVICES = ["apigatewayv2"]

_TAGS = {"sim2real": CHECK}
_STAGE = "v1"
_ROUTE = "post"

# Both models require a string "text"; only the selection key decides which one applies.
_NEEDS_TEXT = {
    "$schema": "http://json-schema.org/draft-04/schema#",
    "type": "object",
    "required": ["text"],
    "properties": {"text": {"type": "string"}},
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


def _deployed(ctx, gw, api_id: str) -> None:
    """Deploy the API to the stage and wait until the deployment leaves PENDING."""
    dep = gw.create_deployment(ApiId=api_id, StageName=_STAGE)["DeploymentId"]
    deadline = time.monotonic() + _budget(ctx, 60)
    while True:
        status = gw.get_deployment(ApiId=api_id, DeploymentId=dep)["DeploymentStatus"]
        if status != "PENDING":
            break
        assert time.monotonic() < deadline, f"deployment {status!r} never left PENDING"
        time.sleep(2)
    assert status == "DEPLOYED", f"the deployment ended {status!r}, expected DEPLOYED"


def _connect(ctx, url: str):
    """Open the stage's socket, retrying while a fresh stage starts serving."""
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


def _ask(ws, message: dict) -> dict:
    """Send one text message and return the next frame, parsed as JSON."""
    ws.send(json.dumps(message))
    return json.loads(ws.recv())


def _quiet_for(ws, window_s: float) -> list:
    """Every frame that arrives on ``ws`` within ``window_s`` seconds."""
    import websocket

    seen = []
    deadline = time.monotonic() + window_s
    while (left := deadline - time.monotonic()) > 0:
        ws.settimeout(left)
        try:
            seen.append(ws.recv())
        except websocket.WebSocketTimeoutException:
            break
    ws.settimeout(15)
    return seen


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
    """A WebSocket message whose model selection key names no request model fails validation with
    'Invalid request body' when the route has no $default model; adding one validates it instead.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/websocket-api-request-validation.html
    """
    gw = ctx.client("apigatewayv2")

    api = gw.create_api(
        Name=ctx.unique_name("sim2real-wsmodelkey-"),
        ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.action",
        Tags=_TAGS,
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: gw.delete_api(ApiId=api_id), "NotFoundException"))

    for name in ("NoteBody", "FallbackBody"):
        gw.create_model(
            ApiId=api_id,
            Name=name,
            ContentType="application/json",
            Schema=json.dumps(_NEEDS_TEXT),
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
        ResponseTemplates={"$default": '{"served": "$context.routeKey"}'},
        TemplateSelectionExpression="\\$default",
    )
    route_id = gw.create_route(
        ApiId=api_id,
        RouteKey=_ROUTE,
        Target=f"integrations/{mock}",
        ModelSelectionExpression="$request.body.kind",
        RequestModels={"note": "NoteBody"},
        RouteResponseSelectionExpression="$default",
    )["RouteId"]
    gw.create_route_response(ApiId=api_id, RouteId=route_id, RouteResponseKey="$default")
    gw.create_stage(ApiId=api_id, StageName=_STAGE, Tags=_TAGS)
    _deployed(ctx, gw, api_id)

    url = ctx.stage_url(api["ApiEndpoint"], _STAGE)
    text = ctx.unique_name("note-")
    served = {"served": _ROUTE}

    ws = _connect(ctx, url)
    try:
        started = time.monotonic()
        control = _ask(ws, {"action": _ROUTE, "kind": "note", "text": text})
        latency = time.monotonic() - started
        assert control == served, f"a body matching the 'note' model was answered {control!r}"

        refused = _ask(ws, {"action": _ROUTE, "kind": "memo", "text": text})
        assert refused.get("message") == "Invalid request body", (
            f"a 'memo' body with no matching model and no $default model got {refused!r}"
        )
        assert "served" not in refused, f"the refused body reached the integration: {refused!r}"
        late = _quiet_for(ws, max(10.0, 3 * latency))
        assert late == [], f"frames arrived after the refusal: {late!r}"

        again = _ask(ws, {"action": _ROUTE, "kind": "note", "text": text})
        assert again == served, f"after the refusal the 'note' body was answered {again!r}"
    finally:
        ws.close()

    gw.update_route(
        ApiId=api_id,
        RouteId=route_id,
        RequestModels={"note": "NoteBody", "$default": "FallbackBody"},
    )
    stored = gw.get_route(ApiId=api_id, RouteId=route_id).get("RequestModels")
    assert stored == {"note": "NoteBody", "$default": "FallbackBody"}, (
        f"GetRoute reports RequestModels {stored!r} after adding the $default model"
    )
    _deployed(ctx, gw, api_id)

    # The new deployment reaches the stage's sockets shortly after it reports DEPLOYED.
    deadline = time.monotonic() + _budget(ctx, 90)
    for attempt in range(1, 11):
        ws = _connect(ctx, url)
        try:
            memo = _ask(ws, {"action": _ROUTE, "kind": "memo", "text": text})
            if memo == served or attempt == 10 or time.monotonic() > deadline:
                invalid = _ask(ws, {"action": _ROUTE, "kind": "memo", "text": 7})
                break
        finally:
            ws.close()
        time.sleep(min(2 * attempt, 8))
    assert memo == served, f"with a $default model the 'memo' body was answered {memo!r}"
    assert invalid.get("message") == "Invalid request body", (
        f"a 'memo' body failing the $default model got {invalid!r}"
    )
    assert "served" not in invalid, f"a body failing the $default model was served: {invalid!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
