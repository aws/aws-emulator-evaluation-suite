"""http-api-cors-with-credentials-echoes-the-requesting-origin."""
from __future__ import annotations

import time

import requests

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-cors-with-credentials-echoes-the-requesting-origin"
GROUP = "cors"
SERVICES = ["apigatewayv2"]

_LISTED = "https://app.example.com"
_SECOND = "https://admin.example.org"
_UNLISTED = "https://other.example.net"
_TAGS = {"sim2real:managed": "true", "sim2real:prefix": "sim2real-behav"}


def _teardown(undo, *not_found: str):
    """Run ``undo()`` as a cleanup; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _preflight(ctx, url: str, origin: str):
    """Send one CORS preflight; return (status, lower-cased headers, body)."""
    resp = requests.request(
        "OPTIONS",
        url,
        headers={
            "Origin": origin,
            "Access-Control-Request-Method": "PUT",
            "Access-Control-Request-Headers": "x-trace",
        },
        timeout=20,
        verify=ctx.http_verify,
    )
    return resp.status_code, {k.lower(): v for k, v in resp.headers.items()}, resp.text


def _cors_view(headers: dict) -> dict:
    return {k: v for k, v in headers.items() if k.startswith("access-control-")}


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """With AllowCredentials, a preflight from each listed origin is answered 204 naming that
    origin (never *) with allow-credentials true; an unlisted origin gets 204 and no CORS headers.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-cors.html
    """
    v2 = ctx.client("apigatewayv2")
    cors = {
        "AllowOrigins": [_LISTED, _SECOND],
        "AllowMethods": ["GET", "PUT"],
        "AllowHeaders": ["x-trace"],
        "AllowCredentials": True,
        "MaxAge": 300,
    }
    api = v2.create_api(
        Name=ctx.unique_name("sim2real-behav-cors-cred-"),
        ProtocolType="HTTP",
        CorsConfiguration=cors,
        Tags=_TAGS,
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: v2.delete_api(ApiId=api_id), "NotFoundException"))
    # The route's integration is never called: API Gateway answers the preflight itself.
    integ = v2.create_integration(
        ApiId=api_id,
        IntegrationType="HTTP_PROXY",
        IntegrationMethod="PUT",
        IntegrationUri=api["ApiEndpoint"] + "/unused",
        PayloadFormatVersion="1.0",
    )["IntegrationId"]
    v2.create_route(ApiId=api_id, RouteKey="PUT /items", Target=f"integrations/{integ}")
    v2.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True, Tags=_TAGS)

    stored = v2.get_api(ApiId=api_id)["CorsConfiguration"]
    assert stored.get("AllowCredentials") is True, f"stored CorsConfiguration {stored!r}"

    url = ctx.stage_url(api["ApiEndpoint"], "$default") + "/items"
    deadline = time.monotonic() + 120
    first = None
    while time.monotonic() < deadline:
        try:
            first = _preflight(ctx, url, _LISTED)
        except requests.RequestException as exc:
            first = ("unreachable", repr(exc), "")
        if first[0] == 204 and "access-control-allow-origin" in first[1]:
            break
        time.sleep(2)

    for origin, got in ((_LISTED, first), (_SECOND, _preflight(ctx, url, _SECOND))):
        status, headers, body = got
        want = {
            "access-control-allow-origin": origin,
            "access-control-allow-credentials": "true",
            "access-control-allow-methods": "GET,PUT",
            "access-control-allow-headers": "x-trace",
            "access-control-max-age": "300",
        }
        assert (status, _cors_view(headers), body) == (204, want, ""), (
            f"preflight from {origin!r} answered {status!r} {_cors_view(headers)!r} body {body!r}; "
            f"expected 204 {want!r} and an empty body"
        )

    status, headers, body = _preflight(ctx, url, _UNLISTED)
    assert (status, _cors_view(headers), body) == (204, {}, ""), (
        f"preflight from an unlisted origin answered {status!r} {_cors_view(headers)!r} "
        f"body {body!r}; expected 204 with no Access-Control-* header"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
