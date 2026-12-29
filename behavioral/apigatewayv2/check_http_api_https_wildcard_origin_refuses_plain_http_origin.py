"""http-api-https-wildcard-origin-refuses-plain-http-origin."""
from __future__ import annotations

import http.client
import ssl
import time
import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-https-wildcard-origin-refuses-plain-http-origin"
GROUP = "cors"
SERVICES = ["apigatewayv2"]

_SECURE = "https://shop.example.org"
_PLAIN = "http://shop.example.org"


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


def _preflight(ctx, url: str, origin: str):
    """(status, access-control-* headers) of one OPTIONS preflight, or (None, {}) with no answer."""
    u = urllib.parse.urlparse(url)
    conn = http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=15,
                                       context=_ssl_context(ctx.http_verify))
    try:
        conn.request("OPTIONS", u.path or "/", headers={
            "Origin": origin,
            "Access-Control-Request-Method": "PUT",
        })
        resp = conn.getresponse()
        resp.read()
        cors = {k.lower(): v for k, v in resp.getheaders() if k.lower().startswith("access-control-")}
        return resp.status, cors
    except (OSError, http.client.HTTPException):
        return None, {}
    finally:
        conn.close()


def _poll(ctx, url: str, origin: str, done, what: str):
    """Repeat the preflight until ``done(status, cors)``; raises when the deadline passes."""
    left = ctx.time_left()
    deadline = time.monotonic() + (90.0 if left is None else max(5.0, min(90.0, left - 60)))
    last = (None, {})
    while True:
        last = _preflight(ctx, url, origin)
        if last[0] is not None and done(*last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never arrived; the last answer was {last!r}")
        time.sleep(2)


def _grant(answer) -> tuple:
    """(status, allowed origin, allowed methods, max age) of a preflight answer."""
    status, cors = answer
    return (status, cors.get("access-control-allow-origin"), cors.get("access-control-allow-methods"),
            cors.get("access-control-max-age"))


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """AllowOrigins https://* grants a preflight from any https origin, echoing it, and none from an
    http origin or a bare scheme; adding http://* through UpdateApi then grants the http origin.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-cors.html
    """
    agw = ctx.client("apigatewayv2")
    api = agw.create_api(
        Name=ctx.unique_name("sim2real-originwild-"),
        ProtocolType="HTTP",
        CorsConfiguration={"AllowOrigins": ["https://*"], "AllowMethods": ["PUT"], "MaxAge": -1},
        Tags={"sim2real": CHECK},
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda i=api_id: agw.delete_api(ApiId=i), "NotFoundException"))
    base = ctx.stage_url(api["ApiEndpoint"], "$default")
    # A stage deploys only with one integrated route; this route is never called.
    integ = agw.create_integration(ApiId=api_id, IntegrationType="HTTP_PROXY",
                                   IntegrationMethod="PUT", IntegrationUri=base + "/unused",
                                   PayloadFormatVersion="1.0")
    agw.create_route(ApiId=api_id, RouteKey="PUT /carts/{id}",
                     Target=f"integrations/{integ['IntegrationId']}")
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True, Tags={"sim2real": CHECK})
    url = base + "/carts/9"
    granted = _poll(ctx, url, _SECURE, lambda s, c: "access-control-allow-origin" in c,
                    "a CORS grant for an https origin")
    assert _grant(granted) == (204, _SECURE, "PUT", "-1"), (
        f"the https origin's preflight was answered {granted!r}"
    )

    # The one break: the origin's scheme is http, which https://* does not cover.
    for origin in (_PLAIN, "https://"):
        status, cors = _poll(ctx, url, origin, lambda s, c: s == 204, f"a 204 preflight from {origin!r}")
        assert cors == {}, f"a preflight from {origin!r} still received CORS headers {cors!r}"

    # A CorsConfiguration given to UpdateApi without MaxAge keeps the stored MaxAge.
    agw.update_api(ApiId=api_id, CorsConfiguration={"AllowOrigins": ["https://*", "http://*"],
                                                    "AllowMethods": ["PUT"]})
    stored = agw.get_api(ApiId=api_id).get("CorsConfiguration") or {}
    assert (sorted(stored.get("AllowOrigins") or []), stored.get("MaxAge")) == (
        ["http://*", "https://*"], -1), f"GetApi reports CorsConfiguration {stored!r}"

    widened = _poll(ctx, url, _PLAIN, lambda s, c: "access-control-allow-origin" in c,
                    "a CORS grant for the http origin after http://* was added")
    assert _grant(widened) == (204, _PLAIN, "PUT", "-1"), (
        f"after widening, the http origin's preflight was answered {widened!r}"
    )
    secure = _preflight(ctx, url, _SECURE)
    assert _grant(secure) == (204, _SECURE, "PUT", "-1"), (
        f"after widening, the https origin's preflight was answered {secure!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
