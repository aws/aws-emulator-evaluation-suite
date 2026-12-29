"""http-api-options-without-request-method-gets-no-cors-grant."""
from __future__ import annotations

import http.client
import ssl
import time
import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-options-without-request-method-gets-no-cors-grant"
GROUP = "cors"
SERVICES = ["apigatewayv2"]

_ORIGIN = "https://board.example.net"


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


def _preflight(ctx, url: str, headers: dict):
    """(status, access-control-* headers) of one OPTIONS preflight, or (None, {}) with no answer."""
    u = urllib.parse.urlparse(url)
    conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=15,
                                       context=_ssl_context(ctx.http_verify))
    try:
        conn.request("OPTIONS", u.path or "/", headers=headers)
        resp = conn.getresponse()
        resp.read()
        cors = {k.lower(): v for k, v in resp.getheaders() if k.lower().startswith("access-control-")}
        return resp.status, cors
    except (OSError, http.client.HTTPException):
        return None, {}
    finally:
        conn.close()


def _poll(ctx, url: str, headers: dict, done, what: str):
    """Repeat the preflight until ``done(status, cors)``; raises when the deadline passes."""
    left = ctx.time_left()
    deadline = time.monotonic() + (90.0 if left is None else max(5.0, min(90.0, left - 60)))
    last = (None, {})
    while True:
        last = _preflight(ctx, url, headers)
        if last[0] is not None and done(*last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never arrived; the last answer was {last!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An OPTIONS request is a CORS preflight only with both Origin and Access-Control-Request-Method:
    with both it is granted, and missing either it is answered 204 with no CORS headers.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-cors.html
    """
    agw = ctx.client("apigatewayv2")
    api = agw.create_api(
        Name=ctx.unique_name("sim2real-noacrm-"),
        ProtocolType="HTTP",
        CorsConfiguration={"AllowOrigins": [_ORIGIN], "AllowMethods": ["DELETE"]},
        Tags={"sim2real": CHECK},
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda i=api_id: agw.delete_api(ApiId=i), "NotFoundException"))
    base = ctx.stage_url(api["ApiEndpoint"], "$default")
    # A stage deploys only with one integrated route; this route is never called.
    integ = agw.create_integration(ApiId=api_id, IntegrationType="HTTP_PROXY",
                                   IntegrationMethod="DELETE", IntegrationUri=base + "/unused",
                                   PayloadFormatVersion="1.0")
    agw.create_route(ApiId=api_id, RouteKey="DELETE /notes/{id}",
                     Target=f"integrations/{integ['IntegrationId']}")
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True, Tags={"sim2real": CHECK})
    url = base + "/notes/3"
    full = {"Origin": _ORIGIN, "Access-Control-Request-Method": "DELETE"}
    granted = _poll(ctx, url, full, lambda s, c: "access-control-allow-origin" in c,
                    "a CORS grant for a complete preflight")
    got = (granted[0], granted[1].get("access-control-allow-origin"),
           granted[1].get("access-control-allow-methods"))
    assert got == (204, _ORIGIN, "DELETE"), f"the complete preflight was answered {granted!r}"

    # The one break per probe: a header the preflight needs is missing or empty.
    for label, headers in (
        ("no Access-Control-Request-Method", {"Origin": _ORIGIN}),
        ("an empty Access-Control-Request-Method", {**full, "Access-Control-Request-Method": ""}),
        ("no Origin", {"Access-Control-Request-Method": "DELETE"}),
    ):
        status, cors = _poll(ctx, url, headers, lambda s, c: s == 204, f"a 204 answer with {label}")
        assert cors == {}, f"an OPTIONS request with {label} still received CORS headers {cors!r}"

    again = _preflight(ctx, url, full)
    assert (again[0], again[1].get("access-control-allow-origin")) == (204, _ORIGIN), (
        f"the complete preflight repeated afterwards was answered {again!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
