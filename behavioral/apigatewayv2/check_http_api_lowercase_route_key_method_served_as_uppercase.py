"""http-api-lowercase-route-key-method-served-as-uppercase."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "http-api-lowercase-route-key-method-served-as-uppercase"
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


def _fetch(ctx, url, method="GET"):
    """Send one unsigned request; return (status, body text)."""
    resp = requests.request(
        method, url, verify=ctx.http_verify, timeout=15, allow_redirects=False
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


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A route key written with a lowercase method is stored with the method uppercased and then
    serves that method only: route "get /items" reads back as GET /items, matches GET, not POST.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/http-api-develop-routes.html
    """
    agw = ctx.client("apigatewayv2")
    api = agw.create_api(
        Name=ctx.unique_name("sim2real-behav-lcmethod-"),
        ProtocolType="HTTP",
        Tags={"sim2real": "route-method-case"},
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
    created = agw.create_route(
        ApiId=api_id,
        RouteKey="get /items",
        AuthorizationType="AWS_IAM",
        Target=f"integrations/{integration_id}",
    )
    assert created["RouteKey"] == "GET /items", (
        f"CreateRoute answered RouteKey {created['RouteKey']!r} for 'get /items'"
    )
    stored = agw.get_route(ApiId=api_id, RouteId=created["RouteId"])
    assert stored["RouteKey"] == "GET /items", f"GetRoute read {stored['RouteKey']!r}"
    agw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)

    base = ctx.stage_url(api["ApiEndpoint"], "$default")
    matched = _await_served(ctx, f"{base}/items", _FORBIDDEN)
    assert matched == _FORBIDDEN, (
        f"GET /items on the IAM route, unsigned, expected {_FORBIDDEN!r}, got {matched!r}"
    )

    posted = _fetch(ctx, f"{base}/items", method="POST")
    assert posted == _NOT_FOUND, (
        f"POST /items has no route of its method; expected {_NOT_FOUND!r}, got {posted!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
