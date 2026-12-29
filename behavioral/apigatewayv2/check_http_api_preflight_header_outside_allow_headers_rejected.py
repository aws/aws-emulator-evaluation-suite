"""http-api-preflight-header-outside-allow-headers-rejected."""
from __future__ import annotations

import http.client
import ssl
import time
import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-preflight-header-outside-allow-headers-rejected"
GROUP = "cors"
SERVICES = ["apigatewayv2"]

_ORIGIN = "https://app.example.com"
_LISTED = "x-ledger-key"
_UNLISTED = "x-audit-trace"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; not-found means gone."""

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


def _preflight(ctx, url: str, request_headers: str):
    """(status, access-control-* headers) of one OPTIONS preflight, or (None, {}) with no answer."""
    u = urllib.parse.urlparse(url)
    conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=15,
                                       context=_ssl_context(ctx.http_verify))
    try:
        conn.request("OPTIONS", u.path or "/", headers={
            "Origin": _ORIGIN,
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": request_headers,
        })
        resp = conn.getresponse()
        resp.read()
        cors = {k.lower(): v for k, v in resp.getheaders() if k.lower().startswith("access-control-")}
        return resp.status, cors
    except (OSError, http.client.HTTPException):
        return None, {}
    finally:
        conn.close()


def _poll(ctx, url: str, request_headers: str, done, what: str):
    """Repeat the preflight until ``done(status, cors)``; raises when the deadline passes."""
    left = ctx.time_left()
    deadline = time.monotonic() + (90.0 if left is None else max(5.0, min(90.0, left - 60)))
    last = (None, {})
    while True:
        last = _preflight(ctx, url, request_headers)
        if last[0] is not None and done(*last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never arrived; the last answer was {last!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A preflight asking for a header outside AllowHeaders gets no CORS grant while a listed header
    does; once UpdateApi adds the header to AllowHeaders, the same preflight is granted.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-cors.html
    """
    agw = ctx.client("apigatewayv2")
    api = agw.create_api(
        Name=ctx.unique_name("sim2real-hdrpreflight-"),
        ProtocolType="HTTP",
        CorsConfiguration={"AllowOrigins": [_ORIGIN], "AllowMethods": ["POST"],
                           "AllowHeaders": [_LISTED]},
        Tags={"sim2real": CHECK},
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda i=api_id: agw.delete_api(ApiId=i), "NotFoundException"))
    base = ctx.stage_url(api["ApiEndpoint"], "$default")
    # A stage deploys only with one integrated route; this route is never called.
    integ = agw.create_integration(ApiId=api_id, IntegrationType="HTTP_PROXY",
                                   IntegrationMethod="POST", IntegrationUri=base + "/unused",
                                   PayloadFormatVersion="1.0")
    agw.create_route(ApiId=api_id, RouteKey="POST /entries",
                     Target=f"integrations/{integ['IntegrationId']}")
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True, Tags={"sim2real": CHECK})
    url = base + "/entries"

    granted = _poll(ctx, url, _LISTED, lambda s, c: "access-control-allow-origin" in c,
                    "a CORS grant for the listed header")
    expect = {"access-control-allow-origin": _ORIGIN, "access-control-allow-methods": "POST",
              "access-control-allow-headers": _LISTED}
    assert granted == (204, expect), f"the listed header's preflight was answered {granted!r}"
    # Header names compare case-insensitively.
    upper = _preflight(ctx, url, _LISTED.upper())
    assert upper == (204, expect), f"the upper-cased listed header's preflight was answered {upper!r}"

    # The one break: the preflight names a header AllowHeaders does not list.
    for asked in (_UNLISTED, f"{_LISTED},{_UNLISTED}"):
        status, cors = _poll(ctx, url, asked, lambda s, c: s == 204, f"a 204 preflight for {asked!r}")
        assert cors == {}, f"a preflight asking for {asked!r} still received CORS headers {cors!r}"

    agw.update_api(ApiId=api_id, CorsConfiguration={"AllowOrigins": [_ORIGIN], "AllowMethods": ["POST"],
                                                    "AllowHeaders": [_LISTED, _UNLISTED]})
    stored = (agw.get_api(ApiId=api_id).get("CorsConfiguration") or {}).get("AllowHeaders")
    assert sorted(stored or []) == sorted([_LISTED, _UNLISTED]), f"GetApi reports AllowHeaders {stored!r}"

    for asked in (_UNLISTED, f"{_LISTED},{_UNLISTED}"):
        status, cors = _poll(ctx, url, asked, lambda s, c: "access-control-allow-origin" in c,
                             f"a CORS grant for {asked!r} after AllowHeaders was widened")
        named = {h.strip() for h in cors.get("access-control-allow-headers", "").split(",")}
        assert (status, cors.get("access-control-allow-origin"), named) == (
            204, _ORIGIN, {_LISTED, _UNLISTED}), (
            f"after widening, a preflight asking for {asked!r} was answered {status!r} {cors!r}"
        )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
