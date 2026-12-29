"""http-api-preflight-lists-the-allowed-methods-in-sorted-order."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-preflight-lists-the-allowed-methods-in-sorted-order"
GROUP = "cors"
SERVICES = ["apigatewayv2"]

_SHOP = "https://shop.example.com"
_CORS = {
    "AllowOrigins": [_SHOP],
    "AllowMethods": ["PUT", "POST", "GET", "DELETE"],
    "AllowHeaders": ["x-order-token"],
    "ExposeHeaders": ["x-order-id"],
    "MaxAge": 120,
}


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
    deadline = time.monotonic() + min(budget_s, (ctx.time_left() or 900.0) - 30)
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


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An HTTP API answers a CORS preflight with Access-Control-Allow-Methods listing the
    configured methods sorted and comma-joined, whatever order AllowMethods was given in; GetApi
    returns AllowMethods as configured.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-cors.html
    """
    agw = ctx.client("apigatewayv2")
    api = agw.create_api(
        Name=ctx.unique_name("sim2real-cors-sorted-"),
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

    stored = agw.get_api(ApiId=api_id)["CorsConfiguration"]["AllowMethods"]
    assert stored == _CORS["AllowMethods"], (
        f"GetApi returned AllowMethods {stored!r}, configured {_CORS['AllowMethods']!r}"
    )

    preflight = {"Origin": _SHOP, "Access-Control-Request-Method": "PUT",
                 "Access-Control-Request-Headers": "x-order-token"}
    status, hdrs, body = _until(ctx, "OPTIONS", base + "/orders/7", preflight,
                                lambda s, h: "access-control-allow-origin" in h, "the preflight answer")
    assert (status, body) == (204, ""), f"the preflight must be 204 with no body, got {status!r} {body[:200]!r}"
    assert hdrs.get("access-control-allow-methods") == "DELETE,GET,POST,PUT", (
        f"Access-Control-Allow-Methods must list the configured methods sorted, got "
        f"{hdrs.get('access-control-allow-methods')!r} for AllowMethods {_CORS['AllowMethods']!r}"
    )
    assert _cors(hdrs) == {
        "access-control-allow-origin": _SHOP,
        "access-control-allow-methods": "DELETE,GET,POST,PUT",
        "access-control-allow-headers": "x-order-token",
        "access-control-max-age": "120",
    }, f"the preflight must carry exactly the configured CORS headers, got {_cors(hdrs)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
