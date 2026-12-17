"""http-api-route-api-key-required-rejected-websocket-route-accepts."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-route-api-key-required-rejected-websocket-route-accepts"
GROUP = "routes"
SERVICES = ["apigatewayv2"]

_LABEL = {"sim2real": "route-api-key-required"}
_REFUSAL = "ApiKeyRequired is not currently supported for HTTP APIs"
_REMEDY = "Please set ApiKeyRequired to false for route"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    got.pop("ResponseMetadata", None)
    raise AssertionError(f"the call was expected to be refused but succeeded: {got!r}")


def _graded(refusal: tuple[str, str]) -> tuple[str, str, str]:
    """The code and the message's two sentences without the route reference that ends it."""
    code, message = refusal
    first, _, rest = message.partition(". ")
    return code, first, rest.rpartition(" ")[0]


def _route_keys(agw, api_id: str) -> list[str]:
    keys, token = [], None
    while True:
        page = agw.get_routes(ApiId=api_id, **({"NextToken": token} if token else {}))
        keys.extend(r["RouteKey"] for r in page["Items"])
        token = page.get("NextToken")
        if not token:
            return sorted(keys)


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """An HTTP API route refuses ApiKeyRequired=true on create and on update and keeps it false,
    while a WebSocket route accepts it; API keys exist only for WebSocket APIs.

    Reference: https://docs.aws.amazon.com/apigatewayv2/latest/api-reference/apis-apiid-routes-routeid.html
    """
    agw = ctx.client("apigatewayv2")
    http_id = agw.create_api(
        Name=ctx.unique_name("sim2real-akr-http-"), ProtocolType="HTTP", Tags=_LABEL
    )["ApiId"]
    ctx.on_cleanup(lambda: agw.delete_api(ApiId=http_id))
    ws_id = agw.create_api(
        Name=ctx.unique_name("sim2real-akr-ws-"),
        ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.verb",
        Tags=_LABEL,
    )["ApiId"]
    ctx.on_cleanup(lambda: agw.delete_api(ApiId=ws_id))

    route_id = agw.create_route(ApiId=http_id, RouteKey="GET /items")["RouteId"]

    created = _refusal(
        lambda: agw.create_route(ApiId=http_id, RouteKey="GET /keyed", ApiKeyRequired=True)
    )
    assert _graded(created) == ("BadRequestException", _REFUSAL, _REMEDY), (
        f"CreateRoute with ApiKeyRequired=true on an HTTP API answered {created!r}"
    )
    keys = _route_keys(agw, http_id)
    assert keys == ["GET /items"], f"after the refused create the HTTP API has routes {keys!r}"

    updated = _refusal(
        lambda: agw.update_route(ApiId=http_id, RouteId=route_id, ApiKeyRequired=True)
    )
    assert _graded(updated) == ("BadRequestException", _REFUSAL, _REMEDY), (
        f"UpdateRoute with ApiKeyRequired=true on an HTTP API answered {updated!r}"
    )
    read = agw.get_route(ApiId=http_id, RouteId=route_id)
    assert read["ApiKeyRequired"] is False, (
        f"after the refused update the HTTP route reads ApiKeyRequired={read['ApiKeyRequired']!r}"
    )

    neighbour = agw.update_route(
        ApiId=http_id, RouteId=route_id, ApiKeyRequired=False, OperationName="listItems"
    )
    assert (neighbour["ApiKeyRequired"], neighbour["OperationName"]) == (False, "listItems"), (
        "UpdateRoute with ApiKeyRequired=false answered "
        f"{(neighbour['ApiKeyRequired'], neighbour.get('OperationName'))!r}"
    )
    reread = agw.get_route(ApiId=http_id, RouteId=route_id)
    assert reread.get("OperationName") == "listItems", (
        f"the accepted update did not persist: OperationName={reread.get('OperationName')!r}"
    )

    ws_route = agw.create_route(ApiId=ws_id, RouteKey="fetch")["RouteId"]
    agw.update_route(ApiId=ws_id, RouteId=ws_route, ApiKeyRequired=True)
    ws_read = agw.get_route(ApiId=ws_id, RouteId=ws_route)
    assert ws_read["ApiKeyRequired"] is True, (
        f"a WebSocket route updated to ApiKeyRequired=true reads {ws_read['ApiKeyRequired']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
