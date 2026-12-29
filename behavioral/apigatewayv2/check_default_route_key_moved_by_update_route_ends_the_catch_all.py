"""default-route-key-moved-by-update-route-ends-the-catch-all."""
from __future__ import annotations

import http.client
import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "default-route-key-moved-by-update-route-ends-the-catch-all"
GROUP = "routing"
SERVICES = ["apigatewayv2"]

# Every route requires SigV4 and the requests below are unsigned, so API Gateway answers them
# itself and this integration address is never dialed.
_BACKEND = "https://example.com/catalog"
_MOVED_KEY = "GET /moved"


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


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _get(url: str, verify) -> tuple:
    """``(status, parsed JSON body)`` of an unsigned GET; ``(None, None)`` when nothing answered."""
    try:
        with urllib.request.urlopen(url, timeout=15, context=_ssl_context(verify)) as resp:
            return resp.status, json.loads(resp.read() or b"null")
    except urllib.error.HTTPError as exc:
        body = exc.read()
        try:
            return exc.code, json.loads(body or b"null")
        except ValueError:
            return exc.code, body.decode("utf-8", "replace")
    except (OSError, http.client.HTTPException):
        return None, None


def _until(ctx, urls: dict, want: dict, verify) -> dict:
    """Poll unsigned GETs of ``urls`` until each answers its ``want``; raise with the last answers."""
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        seen = {name: _get(url, verify) for name, url in urls.items()}
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"after {cap:.0f}s the stage answered {seen!r}, expected {want!r}")
        time.sleep(2)


def _route_keys(agw, api_id: str) -> list:
    keys, token = [], None
    while True:
        page = agw.get_routes(ApiId=api_id, **({"NextToken": token} if token else {}))
        keys.extend(r["RouteKey"] for r in page.get("Items", []))
        token = page.get("NextToken")
        if not token:
            return sorted(keys)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateRoute moves an HTTP API's $default route to a new key: the stage stops catching every
    path, which then answers 404, and only the new key still reaches the route.
    """
    agw = ctx.client("apigatewayv2")
    api = agw.create_api(Name=ctx.unique_name("sim2real-defkey-"), ProtocolType="HTTP",
                         Tags={"sim2real": CHECK})
    ctx.on_cleanup(_teardown(lambda a=api["ApiId"]: agw.delete_api(ApiId=a), "NotFoundException"))
    api_id = api["ApiId"]
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"CreateApi returned ApiId {api_id!r}"
    integ = agw.create_integration(ApiId=api_id, IntegrationType="HTTP_PROXY",
                                   IntegrationMethod="GET", IntegrationUri=_BACKEND,
                                   PayloadFormatVersion="1.0")
    integration_id = integ["IntegrationId"]
    assert re.fullmatch(r"[a-z0-9]{7}", integration_id), (
        f"CreateIntegration returned IntegrationId {integration_id!r}"
    )
    route = agw.create_route(ApiId=api_id, RouteKey="$default", AuthorizationType="AWS_IAM",
                             Target=f"integrations/{integration_id}")
    route_id = route["RouteId"]
    assert re.fullmatch(r"[a-z0-9]{7}", route_id), f"CreateRoute returned RouteId {route_id!r}"
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True, Tags={"sim2real": CHECK})

    base = ctx.stage_url(api["ApiEndpoint"], "$default")
    urls = {"other": f"{base}/orders/7", "moved": f"{base}/moved"}
    denied = (403, {"message": "Forbidden"})
    unrouted = (404, {"message": "Not Found"})
    # Before the move the $default route catches both paths, and its SigV4 requirement refuses them.
    _until(ctx, urls, {"other": denied, "moved": denied}, ctx.http_verify)

    moved = agw.update_route(ApiId=api_id, RouteId=route_id, RouteKey=_MOVED_KEY)
    assert (moved["RouteId"], moved["RouteKey"]) == (route_id, _MOVED_KEY), (
        f"UpdateRoute answered route {moved['RouteId']!r} with key {moved['RouteKey']!r}"
    )
    read = agw.get_route(ApiId=api_id, RouteId=route_id)
    assert (read["RouteKey"], read.get("AuthorizationType")) == (_MOVED_KEY, "AWS_IAM"), (
        f"the moved route reads key {read['RouteKey']!r} auth {read.get('AuthorizationType')!r}"
    )
    keys = _route_keys(agw, api_id)
    assert keys == [_MOVED_KEY], f"after the move the API lists route keys {keys!r}"

    # The automatic deployment takes the new key: an unmatched path has no route left to reach.
    _until(ctx, urls, {"other": unrouted, "moved": denied}, ctx.http_verify)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
