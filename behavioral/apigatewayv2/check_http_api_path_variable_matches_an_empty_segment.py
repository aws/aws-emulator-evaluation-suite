"""http-api-path-variable-matches-an-empty-segment."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-path-variable-matches-an-empty-segment"
GROUP = "invoke"
SERVICES = ["apigatewayv2"]

_FORBIDDEN = (403, '{"message":"Forbidden"}')
_NOT_FOUND = (404, '{"message":"Not Found"}')


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _fetch(ctx, url):
    """Send one unsigned GET; return (status, body text)."""
    resp = requests.request(
        "GET", url, verify=ctx.http_verify, timeout=15, allow_redirects=False
    )
    return resp.status_code, resp.text


def _await_served(ctx, url, want):
    """Poll ``url`` until it answers ``want``, bounded by the check's remaining time."""
    left = ctx.time_left()
    budget_s = min(120.0, (left - 30.0) if left else 120.0)
    deadline = time.monotonic() + budget_s
    seen = None
    while True:
        try:
            seen = _fetch(ctx, url)
        except requests.ConnectionError as err:  # name resolution or connect while the stage settles
            seen = repr(err)
        if seen == want or time.monotonic() >= deadline:
            return seen
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A non-greedy path variable matches exactly one segment, an empty one included: on GET
    /items/{id} the paths /items/x and /items/ reach the IAM route (403), /items and /items/x/y 404.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-develop-routes.html
    """
    agw = ctx.client("apigatewayv2")
    api = agw.create_api(
        Name=ctx.unique_name("sim2real-behav-pathvar-"),
        ProtocolType="HTTP",
        Tags={"sim2real": "route-path-variable"},
    )
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: agw.delete_api(ApiId=api_id), "NotFoundException"))

    # The integration is never dialed: every request here is unsigned and stops at IAM authorization.
    integration_id = agw.create_integration(
        ApiId=api_id,
        IntegrationType="HTTP_PROXY",
        IntegrationMethod="ANY",
        IntegrationUri=f"{api['ApiEndpoint']}/unreached",
        PayloadFormatVersion="1.0",
    )["IntegrationId"]
    route = agw.create_route(
        ApiId=api_id,
        RouteKey="GET /items/{id}",
        AuthorizationType="AWS_IAM",
        Target=f"integrations/{integration_id}",
    )
    assert route["RouteKey"] == "GET /items/{id}", f"route stored as {route['RouteKey']!r}"
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)

    base = ctx.stage_url(api["ApiEndpoint"], "$default")
    matched = _await_served(ctx, f"{base}/items/x", _FORBIDDEN)
    assert matched == _FORBIDDEN, (
        f"GET /items/x on GET /items/{{id}}, unsigned, expected {_FORBIDDEN!r}, got {matched!r}"
    )

    empty = _fetch(ctx, f"{base}/items/")
    assert empty == _FORBIDDEN, (
        f"GET /items/ (an empty segment for {{id}}) expected {_FORBIDDEN!r} from the route, "
        f"got {empty!r}"
    )

    for path in ("/items", "/items/x/y"):
        got = _fetch(ctx, f"{base}{path}")
        assert got == _NOT_FOUND, (
            f"GET {path} has no segment or two for one path variable; "
            f"expected {_NOT_FOUND!r}, got {got!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
