"""default-stage-name-as-path-prefix-not-found."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'default-stage-name-as-path-prefix-not-found'
GROUP = 'stages'
SERVICES = ['apigatewayv2']

_FORBIDDEN = {"message": "Forbidden"}
_NOT_FOUND = {"message": "Not Found"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _fetch(ctx, url: str) -> tuple[int, object]:
    """Status and JSON body (raw text when it is not JSON) of an unsigned GET."""
    resp = requests.get(url, timeout=15, verify=ctx.http_verify)
    try:
        return resp.status_code, resp.json()
    except ValueError:
        return resp.status_code, resp.text[:300]


def _until_answers(ctx, url: str, status: int) -> object:
    """Repeat an unsigned GET until ``status`` comes back; a new stage deploys after it is created."""
    seen = None
    delay = 1.0
    for _ in range(20):
        seen = _fetch(ctx, url)
        if seen[0] == status:
            return seen[1]
        left = ctx.time_left()
        if left is not None and left < 40:
            break
        time.sleep(delay)
        delay = min(delay * 1.5, 8.0)
    raise AssertionError(f"an unsigned GET of a stage path never answered {status}; last {seen!r}")


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """The $default stage serves routes at the API's root, so a path that begins with /$default
    matches no route, while a named stage is reached under its own name.
    """
    apigw = ctx.client("apigatewayv2")
    name = ctx.unique_name("sim2real-behav-dsp-")

    api = apigw.create_api(Name=name, ProtocolType="HTTP", Tags={"sim2real": CHECK})
    api_id = api["ApiId"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_api(ApiId=api_id), "NotFoundException"))

    root = ctx.stage_url(api["ApiEndpoint"], "$default")
    named = ctx.stage_url(api["ApiEndpoint"], "beta")

    # The route requires IAM from its creation and its backend is this API itself; an unsigned
    # request is refused at the route and never forwarded.
    target = apigw.create_integration(
        ApiId=api_id, IntegrationType="HTTP_PROXY", IntegrationMethod="GET",
        IntegrationUri=root + "/unrouted", PayloadFormatVersion="1.0",
    )
    apigw.create_route(
        ApiId=api_id, RouteKey="GET /probe", AuthorizationType="AWS_IAM",
        Target="integrations/" + target["IntegrationId"],
    )
    apigw.create_stage(ApiId=api_id, StageName="$default", AutoDeploy=True)
    apigw.create_stage(ApiId=api_id, StageName="beta", AutoDeploy=True)

    at_root = _until_answers(ctx, root + "/probe", 403)
    assert at_root == _FORBIDDEN, f"the route at the API root refused with body {at_root!r}"
    under_name = _until_answers(ctx, named + "/probe", 403)
    assert under_name == _FORBIDDEN, f"the route under /beta refused with body {under_name!r}"

    prefixed = _fetch(ctx, root + "/$default/probe")
    assert prefixed == (404, _NOT_FOUND), (
        f"GET /$default/probe answered {prefixed!r}, expected (404, {_NOT_FOUND!r}): the $default "
        "stage name is not a path segment"
    )
    again = _fetch(ctx, root + "/probe")
    assert again == (403, _FORBIDDEN), (
        f"the root route answered {again!r} after the prefixed request, expected (403, {_FORBIDDEN!r})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
