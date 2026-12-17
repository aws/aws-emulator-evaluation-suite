"""quick-create-route-key-update-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "quick-create-route-key-update-rejected"
GROUP = "quick-create"
SERVICES = ["apigatewayv2"]

_LABELS = {"sim2real": CHECK}
# Quick-create targets are configuration only; no request is ever sent through them.
_TARGET = "https://example.com/orders"
_NEW_TARGET = "https://example.com/orders-v2"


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


def _all(fn, **kw) -> list:
    """Every item of a NextToken-paged apigatewayv2 listing."""
    items, token = [], None
    while True:
        page = fn(**kw, **({"NextToken": token} if token else {}))
        items.extend(page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return items


def _routes(agw, api_id: str) -> list:
    return [(r["RouteId"], r["RouteKey"], r.get("Target")) for r in _all(agw.get_routes, ApiId=api_id)]


def _integrations(agw, api_id: str) -> list:
    return [
        (i["IntegrationId"], i.get("IntegrationType"), i.get("IntegrationUri"))
        for i in _all(agw.get_integrations, ApiId=api_id)
    ]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateApi refuses a new RouteKey on a quick-created HTTP API and leaves its synthesized route
    as it was, while an update without RouteKey keeps the route and a new Target rewrites the
    quick-create integration's URI in place.
    """
    agw = ctx.client("apigatewayv2")
    api_id = agw.create_api(
        Name=ctx.unique_name("sim2real-qcrk-"),
        ProtocolType="HTTP",
        RouteKey="GET /orders",
        Target=_TARGET,
        Description="as created",
        Tags=_LABELS,
    )["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))

    initial_integrations = _integrations(agw, api_id)
    assert len(initial_integrations) == 1, (
        f"quick create made {len(initial_integrations)} integrations, expected 1"
    )
    integ_id, integ_type, integ_uri = initial_integrations[0]
    assert (integ_type, integ_uri) == ("HTTP_PROXY", _TARGET), (
        f"the quick-create integration is {integ_type!r} to {integ_uri!r}"
    )
    target = f"integrations/{integ_id}"
    initial = _routes(agw, api_id)
    assert len(initial) == 1, f"quick create made {len(initial)} routes, expected exactly one"
    route_id = initial[0][0]
    assert initial[0][1:] == ("GET /orders", target), f"the synthesized route is {initial[0][1:]!r}"

    got = _refusal(
        lambda: agw.update_api(ApiId=api_id, RouteKey="POST /orders")
    )
    want = (
        "BadRequestException",
        "The RouteKey cannot be modified for an API created via quick create",
    )
    assert got == want, f"a new RouteKey on a quick-created API answered {got!r}, expected {want!r}"
    assert _routes(agw, api_id) == [(route_id, "GET /orders", target)], (
        f"the refused update changed the routes to {_routes(agw, api_id)!r}"
    )

    # The legal neighbour: an update without RouteKey applies and keeps the route.
    agw.update_api(ApiId=api_id, Description="changed")
    desc = agw.get_api(ApiId=api_id).get("Description")
    assert desc == "changed", f"the update without RouteKey left Description {desc!r}"
    assert _routes(agw, api_id) == [(route_id, "GET /orders", target)], (
        f"an update without RouteKey changed the routes to {_routes(agw, api_id)!r}"
    )

    agw.update_api(ApiId=api_id, Target=_NEW_TARGET)
    after = _integrations(agw, api_id)
    assert after == [(integ_id, "HTTP_PROXY", _NEW_TARGET)], (
        f"a new Target left the integrations as {after!r}; expected the same integration with "
        f"URI {_NEW_TARGET!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
