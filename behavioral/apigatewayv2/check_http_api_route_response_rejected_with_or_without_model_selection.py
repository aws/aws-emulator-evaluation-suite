"""http-api-route-response-rejected-with-or-without-model-selection."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-route-response-rejected-with-or-without-model-selection"
GROUP = "route-responses"
SERVICES = ["apigatewayv2"]

_LABELS = {"sim2real": CHECK}
_SELECT = "$request.body.kind"
_MODELS = {"reply": "Reply"}
_HTTP_REFUSAL = (
    "RouteResponses are currently not supported for this API protocol type. This is because the "
    "API may only be configured with proxy integration at this time."
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn()`` raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _route_responses(agw, api_id: str, route_id: str) -> list:
    items, token = [], None
    while True:
        page = agw.get_route_responses(
            ApiId=api_id, RouteId=route_id, **({"NextToken": token} if token else {})
        )
        items.extend(page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return items


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A WebSocket route takes a $default route response with a ModelSelectionExpression, while an
    HTTP API refuses any route response, with or without one, and stores none.
    """
    agw = ctx.client("apigatewayv2")
    ws_id = agw.create_api(
        Name=ctx.unique_name("sim2real-rr-ws-"),
        ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.op",
        Tags=_LABELS,
    )["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=ws_id), "NotFoundException"))
    http_id = agw.create_api(
        Name=ctx.unique_name("sim2real-rr-http-"), ProtocolType="HTTP", Tags=_LABELS
    )["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=http_id), "NotFoundException"))

    # Positive control: a WebSocket route accepts the model selection and keeps it.
    agw.create_model(
        ApiId=ws_id, Name="Reply", ContentType="application/json", Schema='{"type": "object"}'
    )
    ws_route = agw.create_route(
        ApiId=ws_id, RouteKey="$default", RouteResponseSelectionExpression="$default"
    )["RouteId"]
    rr_id = agw.create_route_response(
        ApiId=ws_id,
        RouteId=ws_route,
        RouteResponseKey="$default",
        ModelSelectionExpression=_SELECT,
        ResponseModels=_MODELS,
    )["RouteResponseId"]
    read = agw.get_route_response(ApiId=ws_id, RouteId=ws_route, RouteResponseId=rr_id)
    assert read.get("ModelSelectionExpression") == _SELECT, (
        f"GetRouteResponse returned ModelSelectionExpression {read.get('ModelSelectionExpression')!r}"
    )
    assert read.get("ResponseModels") == _MODELS, (
        f"GetRouteResponse returned ResponseModels {read.get('ResponseModels')!r}"
    )

    http_route = agw.create_route(ApiId=http_id, RouteKey="GET /items")["RouteId"]
    with_select = _refusal(
        lambda: agw.create_route_response(
            ApiId=http_id,
            RouteId=http_route,
            RouteResponseKey="$default",
            ModelSelectionExpression=_SELECT,
        )
    )
    assert with_select == ("BadRequestException", _HTTP_REFUSAL), (
        f"a route response with a ModelSelectionExpression on an HTTP API answered {with_select!r}"
    )
    bare = _refusal(
        lambda: agw.create_route_response(
            ApiId=http_id, RouteId=http_route, RouteResponseKey="$default"
        )
    )
    assert bare == ("BadRequestException", _HTTP_REFUSAL), (
        f"a plain route response on an HTTP API answered {bare!r}"
    )
    stored = _route_responses(agw, http_id, http_route)
    assert stored == [], f"the refused calls left route responses on the HTTP route: {stored!r}"

    kept = [r["RouteResponseId"] for r in _route_responses(agw, ws_id, ws_route)]
    assert kept == [rr_id], f"the WebSocket route lists route responses {kept!r}, expected one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
