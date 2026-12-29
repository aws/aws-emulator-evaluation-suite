"""imported-cors-extension-preflight-refuses-unlisted-origin."""
from __future__ import annotations

import http.client
import json
import re
import ssl
import time
import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "imported-cors-extension-preflight-refuses-unlisted-origin"
GROUP = "import"
SERVICES = ["apigatewayv2"]

_LISTED = "https://example.org"
_UNLISTED = "https://example.net"
_CACHE_S = 90


def _definition(title: str) -> str:
    """OpenAPI 3.0 with one POST route and a CORS extension allowing one origin."""
    return json.dumps({
        "openapi": "3.0.1",
        "info": {"title": title, "version": "1.0"},
        "x-amazon-apigateway-cors": {
            "allowOrigins": [_LISTED],
            "allowMethods": ["POST"],
            "maxAge": _CACHE_S,
        },
        "paths": {"/orders": {"post": {"responses": {"200": {"description": "accepted"}}}}},
    })


def _teardown(undo, *not_found: str):
    """Run ``undo()`` at cleanup; only the API's own not-found code counts as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _preflight(base: str, path: str, origin: str, verify) -> tuple:
    """``(status, lower-cased headers)`` of an OPTIONS preflight; ``(None, {})`` with no answer."""
    url = urllib.parse.urlsplit(base)
    conn_cls = http.client.HTTPSConnection if url.scheme == "https" else http.client.HTTPConnection
    kwargs = {"context": _ssl_context(verify)} if url.scheme == "https" else {}
    conn = conn_cls(url.netloc, timeout=15, **kwargs)
    try:
        conn.request("OPTIONS", url.path.rstrip("/") + path, headers={
            "Origin": origin, "Access-Control-Request-Method": "POST",
        })
        resp = conn.getresponse()
        resp.read()
        return resp.status, {k.lower(): v for k, v in resp.getheaders()}
    except (OSError, http.client.HTTPException):
        return None, {}
    finally:
        conn.close()


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """An imported OpenAPI CORS extension governs the deployed stage's preflight: the listed origin
    is allowed with the imported cache age, an unlisted one gets no CORS headers until it is added.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-cors.html
    """
    agw = ctx.client("apigatewayv2")

    api = agw.import_api(Body=_definition(ctx.unique_name("sim2real-impcors-")))
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), (
        f"the API id {api_id!r} is not ten lower-case letters or digits"
    )
    published = urllib.parse.urlsplit(ctx.endpoint_url(api["ApiEndpoint"]))
    assert published.scheme == "https" and (published.hostname or "").startswith(f"{api_id}."), (
        f"the API endpoint {api['ApiEndpoint']!r} is not an https host under the API id"
    )
    # A route needs a target before the stage can deploy; the API's own endpoint serves as one.
    integration = agw.create_integration(
        ApiId=api_id, IntegrationType="HTTP_PROXY", IntegrationMethod="POST",
        IntegrationUri=api["ApiEndpoint"] + "/backend", PayloadFormatVersion="1.0",
    )
    integration_id = integration["IntegrationId"]
    assert re.fullmatch(r"[a-z0-9]{7}", integration_id), (
        f"the integration id {integration_id!r} is not seven lower-case letters or digits"
    )
    routes = agw.get_routes(ApiId=api_id).get("Items", [])
    assert [r["RouteKey"] for r in routes] == ["POST /orders"], (
        f"the import created routes {[r['RouteKey'] for r in routes]!r}"
    )
    route_id = routes[0]["RouteId"]
    assert re.fullmatch(r"[a-z0-9]{7}", route_id), (
        f"the route id {route_id!r} is not seven lower-case letters or digits"
    )
    agw.update_route(ApiId=api_id, RouteId=route_id, Target=f"integrations/{integration_id}")
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)
    base = ctx.stage_url(api["ApiEndpoint"], "$default")

    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 60)))
    status, headers = _preflight(base, "/orders", _LISTED, ctx.http_verify)
    # A new stage answers 404 or not at all until its first deployment is live.
    while (status is None or status == 404) and time.monotonic() < deadline:
        time.sleep(2)
        status, headers = _preflight(base, "/orders", _LISTED, ctx.http_verify)
    assert status == 204, f"the listed origin's preflight answered {status!r} {headers!r}"
    assert headers.get("access-control-allow-origin") == _LISTED, (
        f"the listed origin was allowed as {headers.get('access-control-allow-origin')!r}"
    )
    assert headers.get("access-control-allow-methods") == "POST", (
        f"the preflight allowed methods {headers.get('access-control-allow-methods')!r}"
    )
    assert headers.get("access-control-max-age") == str(_CACHE_S), (
        f"the preflight cache age was {headers.get('access-control-max-age')!r}, not {_CACHE_S}"
    )

    other_status, other_headers = _preflight(base, "/orders", _UNLISTED, ctx.http_verify)
    granted = sorted(k for k in other_headers if k.startswith("access-control-"))
    assert other_status == 204 and granted == [], (
        f"the unlisted origin's preflight answered {other_status!r} with CORS headers {granted!r}"
    )

    agw.update_api(ApiId=api_id, CorsConfiguration={
        "AllowOrigins": [_LISTED, _UNLISTED], "AllowMethods": ["POST"], "MaxAge": _CACHE_S,
    })
    # The stage serves the new CORS configuration once its automatic deployment is live.
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60)))
    other_status, other_headers = _preflight(base, "/orders", _UNLISTED, ctx.http_verify)
    while (other_headers.get("access-control-allow-origin") != _UNLISTED
           and time.monotonic() < deadline):
        time.sleep(2)
        other_status, other_headers = _preflight(base, "/orders", _UNLISTED, ctx.http_verify)
    assert other_status == 204, f"after the update the preflight answered {other_status!r}"
    assert other_headers.get("access-control-allow-origin") == _UNLISTED, (
        "once listed, the origin was allowed as "
        f"{other_headers.get('access-control-allow-origin')!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
