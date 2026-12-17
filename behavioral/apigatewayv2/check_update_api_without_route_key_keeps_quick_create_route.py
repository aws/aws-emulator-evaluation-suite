"""update-api-without-route-key-keeps-quick-create-route."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-api-without-route-key-keeps-quick-create-route"
GROUP = "quick-create"
SERVICES = ["apigatewayv2"]

_LABEL = {"sim2real": "qc-routekey"}


def _gone(fn, code):
    def undo():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
    return undo


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        answered = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the update was expected to be refused but returned {answered!r}")


def _all(fetch, api_id):
    out, token = [], None
    while True:
        page = fetch(ApiId=api_id, **({"NextToken": token} if token else {}))
        out.extend(page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return out


def _shape(gw, api_id):
    """(route id, route key, route target) of the API's single route, and its integrations."""
    routes = _all(gw.get_routes, api_id)
    assert len(routes) == 1, f"a quick-created API must hold one route, got {routes!r}"
    r = routes[0]
    return (r["RouteId"], r["RouteKey"], r.get("Target")), _all(gw.get_integrations, api_id)


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """UpdateApi with a new Target and no RouteKey keeps the quick-created route and retargets its
    integration in place, while a RouteKey change on that API is refused and changes nothing.
    """
    gw = ctx.client("apigatewayv2")
    dest = gw.create_api(
        Name=ctx.unique_name("sim2real-qcrk-dest-"), ProtocolType="HTTP",
        DisableExecuteApiEndpoint=True, Tags=_LABEL,
    )
    ctx.on_cleanup(_gone(lambda i=dest["ApiId"]: gw.delete_api(ApiId=i), "NotFoundException"))
    old, new = dest["ApiEndpoint"] + "/v1", dest["ApiEndpoint"] + "/v2"

    api_id = gw.create_api(
        Name=ctx.unique_name("sim2real-qcrk-"), ProtocolType="HTTP", Target=old,
        RouteKey="GET /orders", DisableExecuteApiEndpoint=True, Tags=_LABEL,
    )["ApiId"]
    ctx.on_cleanup(_gone(lambda i=api_id: gw.delete_api(ApiId=i), "NotFoundException"))

    (rid, key, target), integs = _shape(gw, api_id)
    assert key == "GET /orders", f"quick create must make the requested route key, got {key!r}"
    assert len(integs) == 1 and integs[0]["IntegrationUri"] == old, (
        f"quick create must make one integration on the Target, got {integs!r}"
    )
    iid = integs[0]["IntegrationId"]
    assert target == f"integrations/{iid}", f"the route must target the integration, got {target!r}"

    gw.update_api(ApiId=api_id, Target=new)
    (rid2, key2, target2), integs2 = _shape(gw, api_id)
    assert (rid2, key2, target2) == (rid, "GET /orders", f"integrations/{iid}"), (
        f"an update without RouteKey must keep the route as it was, got key {key2!r}, "
        f"same id={rid2 == rid}, target {target2!r}"
    )
    assert [(i["IntegrationId"] == iid, i["IntegrationUri"], i["IntegrationType"])
            for i in integs2] == [(True, new, "HTTP_PROXY")], (
        f"the same integration must now be an HTTP_PROXY to the new Target, got {integs2!r}"
    )

    got = _refusal(lambda: gw.update_api(ApiId=api_id, RouteKey="POST /orders"))
    assert got == ("BadRequestException",
                   "The RouteKey cannot be modified for an API created via quick create"), (
        f"a RouteKey change on a quick-created API must be refused, got {got!r}"
    )
    (rid3, key3, target3), integs3 = _shape(gw, api_id)
    assert (rid3, key3, target3) == (rid, "GET /orders", f"integrations/{iid}"), (
        f"the refused RouteKey change must leave the route, got key {key3!r}, "
        f"same id={rid3 == rid}, target {target3!r}"
    )
    assert [i["IntegrationUri"] for i in integs3] == [new], (
        f"the refused RouteKey change must leave the Target alone, got {integs3!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
