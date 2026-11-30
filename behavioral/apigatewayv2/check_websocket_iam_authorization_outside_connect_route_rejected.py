"""websocket-iam-authorization-outside-connect-route-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "websocket-iam-authorization-outside-connect-route-rejected"
GROUP = "route-authorization"
SERVICES = ["apigatewayv2"]

_REFUSAL = "Currently, authorization is restricted to the $connect route only"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn()`` raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was accepted where a refusal was expected: {out!r}")


def _route_auth(gw, api_id: str) -> dict:
    pages = gw.get_paginator("get_routes").paginate(ApiId=api_id)
    return {r["RouteKey"]: r.get("AuthorizationType") for p in pages for r in p["Items"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A WebSocket API takes AWS_IAM authorization on its $connect route only: a message route
    created or updated to AWS_IAM is refused, and the route keeps the authorization it had.
    """
    gw = ctx.client("apigatewayv2")
    api_id = gw.create_api(
        Name=ctx.unique_name("sim2real-wsiamroute-"),
        ProtocolType="WEBSOCKET",
        RouteSelectionExpression="$request.body.action",
        Tags={"sim2real": CHECK},
    )["ApiId"]
    ctx.on_cleanup(_teardown(lambda: gw.delete_api(ApiId=api_id), "NotFoundException"))
    target = "integrations/" + gw.create_integration(ApiId=api_id, IntegrationType="MOCK")[
        "IntegrationId"
    ]

    connect = gw.create_route(
        ApiId=api_id, RouteKey="$connect", Target=target, AuthorizationType="AWS_IAM"
    )
    assert connect["AuthorizationType"] == "AWS_IAM", (
        f"the $connect control route reported {connect.get('AuthorizationType')!r}, not AWS_IAM"
    )

    got = _refusal(lambda: gw.create_route(
        ApiId=api_id, RouteKey="orders", Target=target, AuthorizationType="AWS_IAM"
    ))
    assert got == ("BadRequestException", _REFUSAL), (
        f"CreateRoute 'orders' with AWS_IAM answered {got!r}"
    )
    routes = _route_auth(gw, api_id)
    assert routes == {"$connect": "AWS_IAM"}, (
        f"after the refused create the API's routes were {routes!r}, expected $connect alone"
    )

    orders = gw.create_route(
        ApiId=api_id, RouteKey="orders", Target=target, AuthorizationType="NONE"
    )["RouteId"]
    got = _refusal(lambda: gw.update_route(
        ApiId=api_id, RouteId=orders, AuthorizationType="AWS_IAM"
    ))
    assert got == ("BadRequestException", _REFUSAL), (
        f"UpdateRoute 'orders' to AWS_IAM answered {got!r}"
    )
    kept = gw.get_route(ApiId=api_id, RouteId=orders).get("AuthorizationType")
    assert kept == "NONE", f"after the refused update route 'orders' reads {kept!r}, not NONE"
    routes = _route_auth(gw, api_id)
    assert routes == {"$connect": "AWS_IAM", "orders": "NONE"}, (
        f"the API's routes ended as {routes!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
