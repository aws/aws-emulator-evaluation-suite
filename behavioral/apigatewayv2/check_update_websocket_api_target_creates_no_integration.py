"""update-websocket-api-target-creates-no-integration."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-websocket-api-target-creates-no-integration"
GROUP = "quick-create"
SERVICES = ["apigatewayv2"]

_LABEL = {"sim2real": "ws-target"}


def _gone(fn, code):
    def undo():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
    return undo


def _all(fetch, api_id):
    out, token = [], None
    while True:
        page = fetch(ApiId=api_id, **({"NextToken": token} if token else {}))
        out.extend(page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return out


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Target in UpdateApi acts only on HTTP APIs: a quick-created HTTP API's integration moves to
    the new Target, while a WebSocket API given the same Target gains no integration or route.
    """
    gw = ctx.client("apigatewayv2")
    dest = gw.create_api(
        Name=ctx.unique_name("sim2real-wstgt-dest-"), ProtocolType="HTTP",
        DisableExecuteApiEndpoint=True, Tags=_LABEL,
    )
    ctx.on_cleanup(_gone(lambda i=dest["ApiId"]: gw.delete_api(ApiId=i), "NotFoundException"))
    first, second = dest["ApiEndpoint"] + "/alpha", dest["ApiEndpoint"] + "/beta"

    quick = gw.create_api(
        Name=ctx.unique_name("sim2real-wstgt-http-"), ProtocolType="HTTP", Target=first,
        DisableExecuteApiEndpoint=True, Tags=_LABEL,
    )["ApiId"]
    ctx.on_cleanup(_gone(lambda i=quick: gw.delete_api(ApiId=i), "NotFoundException"))

    ws_name = ctx.unique_name("sim2real-wstgt-ws-")
    ws = gw.create_api(
        Name=ws_name, ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.op", Tags=_LABEL,
    )["ApiId"]
    ctx.on_cleanup(_gone(lambda i=ws: gw.delete_api(ApiId=i), "NotFoundException"))

    gw.update_api(ApiId=quick, Target=second)
    uris = [(i.get("IntegrationUri"), i.get("IntegrationType")) for i in _all(gw.get_integrations, quick)]
    assert uris == [(second, "HTTP_PROXY")], (
        f"the HTTP API's one integration must be an HTTP_PROXY to the new Target, got {uris!r}"
    )

    answer = gw.update_api(ApiId=ws, Target=second)
    assert (answer["ApiId"], answer["ProtocolType"]) == (ws, "WEBSOCKET"), (
        f"UpdateApi must answer for the WebSocket API, got {answer.get('ProtocolType')!r}"
    )
    integs = _all(gw.get_integrations, ws)
    assert integs == [], f"a Target on a WebSocket API must create no integration, found {integs!r}"
    routes = _all(gw.get_routes, ws)
    assert routes == [], f"a Target on a WebSocket API must create no route, found {routes!r}"
    after = gw.get_api(ApiId=ws)
    kept = (after["Name"], after["ProtocolType"], after["RouteSelectionExpression"])
    assert kept == (ws_name, "WEBSOCKET", "$request.body.op"), (
        f"the WebSocket API's own fields must be unchanged, got {kept!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
