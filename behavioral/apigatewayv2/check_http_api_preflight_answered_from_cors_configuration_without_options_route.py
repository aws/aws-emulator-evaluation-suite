"""http-api-preflight-answered-from-cors-configuration-without-options-route."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-preflight-answered-from-cors-configuration-without-options-route"
GROUP = "cors"
SERVICES = ["apigatewayv2"]

_SHOP = "https://shop.example.com"
_STRANGER = "https://elsewhere.example.net"
_CORS = {
    "AllowOrigins": [_SHOP],
    "AllowMethods": ["PUT", "DELETE"],
    "AllowHeaders": ["x-order-token"],
    "ExposeHeaders": ["x-order-id"],
    "MaxAge": 120,
}
_NOT_FOUND = '{"message":"Not Found"}'


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _send(ctx, method: str, url: str, headers: dict) -> tuple[int, dict, str]:
    resp = requests.request(method, url, headers=headers, verify=ctx.http_verify, timeout=15,
                            allow_redirects=False)
    return resp.status_code, {k.lower(): v for k, v in resp.headers.items()}, resp.text


def _until(ctx, method: str, url: str, headers: dict, done, what: str, budget_s: float = 90.0):
    """Repeat one request until ``done(status, headers)``; the stage and CORS change settle late."""
    deadline = time.monotonic() + min(budget_s, ctx.time_left() - 30)
    last = None
    while True:
        try:
            last = _send(ctx, method, url, headers)
            if done(last[0], last[1]):
                return last
        except requests.ConnectionError as exc:
            last = ("connection error", {}, str(exc)[:200])
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held; last answer {last!r}")
        time.sleep(2)


def _cors(headers: dict) -> dict:
    return {k: v for k, v in headers.items() if k.startswith("access-control-")}


def _tokens(value: str | None) -> set[str]:
    return {t.strip().upper() for t in (value or "").split(",") if t.strip()}


def _assert_allowed(answer: tuple[int, dict, str], what: str) -> None:
    status, hdrs, body = answer
    assert (status, body) == (204, ""), f"{what} must be 204 with no body, got {status!r} {body[:200]!r}"
    fixed = {k: v for k, v in _cors(hdrs).items() if k != "access-control-allow-methods"}
    assert fixed == {
        "access-control-allow-origin": _SHOP,
        "access-control-allow-headers": "x-order-token",
        "access-control-max-age": "120",
    }, f"{what} must carry exactly the configured CORS headers, got {_cors(hdrs)!r}"
    methods = _tokens(hdrs.get("access-control-allow-methods"))
    assert methods == {"PUT", "DELETE"}, f"{what} must allow PUT and DELETE, got {methods!r}"


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An HTTP API's CORS configuration answers a preflight with no OPTIONS route, on any path:
    an allowed origin and method get exactly the configured headers, anything else gets none, and
    deleting the configuration leaves the same preflight a 404.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-cors.html
    """
    agw = ctx.client("apigatewayv2")
    api = agw.create_api(
        Name=ctx.unique_name("sim2real-cors-noroute-"),
        ProtocolType="HTTP",
        CorsConfiguration=dict(_CORS),
        Tags={"sim2real": CHECK},
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    base = ctx.stage_url(api["ApiEndpoint"], "$default")
    integ = agw.create_integration(ApiId=api_id, IntegrationType="HTTP_PROXY",
                                   IntegrationMethod="PUT", IntegrationUri=base + "/sink",
                                   PayloadFormatVersion="1.0")
    # The route is never called: auto-deploy needs one route with an integration to deploy at all.
    agw.create_route(ApiId=api_id, RouteKey="PUT /orders/{id}",
                             Target=f"integrations/{integ['IntegrationId']}")
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)

    url = base + "/orders/7"
    preflight = {"Origin": _SHOP, "Access-Control-Request-Method": "PUT",
                 "Access-Control-Request-Headers": "x-order-token"}

    ok = _until(ctx, "OPTIONS", url, preflight,
                lambda s, h: "access-control-allow-origin" in h, "the preflight answer")
    _assert_allowed(ok, "a preflight on the routed path")

    for label, headers in (
        ("an origin outside AllowOrigins", {**preflight, "Origin": _STRANGER}),
        ("a method outside AllowMethods", {**preflight, "Access-Control-Request-Method": "PATCH"}),
    ):
        status, hdrs, body = _send(ctx, "OPTIONS", url, headers)
        assert (status, body, _cors(hdrs)) == (204, "", {}), (
            f"a preflight naming {label} must be 204 with no CORS headers, got {status!r} "
            f"{_cors(hdrs)!r} {body[:200]!r}"
        )

    status, hdrs, body = _send(ctx, "GET", url, {"Origin": _SHOP})
    assert (status, body, _cors(hdrs)) == (404, _NOT_FOUND, {}), (
        f"a GET no route matches must be 404 Not Found with no CORS headers, got {status!r} "
        f"{_cors(hdrs)!r} {body[:200]!r}"
    )

    _assert_allowed(_send(ctx, "OPTIONS", base + "/unrouted/path", preflight),
                    "a preflight on a path no route matches")

    agw.delete_cors_configuration(ApiId=api_id)
    assert "CorsConfiguration" not in agw.get_api(ApiId=api_id), "GetApi still reports a CORS configuration"
    status, hdrs, body = _until(ctx, "OPTIONS", url, preflight,
                                lambda s, h: "access-control-allow-origin" not in h,
                                "the preflight after DeleteCorsConfiguration")
    assert (status, body, _cors(hdrs)) == (404, _NOT_FOUND, {}), (
        f"with no CORS configuration and no OPTIONS route the preflight must be 404 Not Found, got "
        f"{status!r} {_cors(hdrs)!r} {body[:200]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
