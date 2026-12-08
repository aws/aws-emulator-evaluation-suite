"""stage-cache-skips-post-and-keys-query-values-case-sensitively."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stage-cache-skips-post-and-keys-query-values-case-sensitively"
GROUP = "caching"
SERVICES = ["apigateway"]

_STAGE = "cached"
# The backend answers with the request id of the call that produced it, so a cached answer
# repeats an earlier id and a fresh one does not.
_TEMPLATE = '{"rid": "$context.requestId"}'


def _with_backoff(fn, attempts: int = 8):
    """Call ``fn``, waiting out only the control plane's per-account rate limit."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == attempts - 1:
                raise
            time.sleep(min(8.0, 1.0 * 2**attempt))
    raise AssertionError("unreachable")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            _with_backoff(undo)
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _call(method: str, url: str, verify) -> tuple[int, str]:
    resp = requests.request(method, url, json={} if method == "POST" else None, timeout=20,
                            verify=verify)
    return resp.status_code, resp.text


def _rid(method: str, url: str, verify) -> str:
    status, text = _call(method, url, verify)
    assert status == 200, f"{method} {url} answered {status}: {text[:200]!r}"
    return json.loads(text)["rid"]


def _cached_rid(url: str, verify, budget_s: float = 240.0) -> str:
    """The id a repeated GET returns once the stage answers it from the cache."""
    deadline = time.monotonic() + budget_s
    seen = [_rid("GET", url, verify)]
    while True:
        seen.append(_rid("GET", url, verify))
        if seen[-1] == seen[-2]:
            return seen[-1]
        if time.monotonic() > deadline:
            raise AssertionError(f"GET {url} was never answered from the cache: {len(seen)} ids "
                                 f"all different")
        time.sleep(2.0)


def _until_serving(url: str, verify, budget_s: float = 180.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        status, text = _call("GET", url, verify)
        if status == 200:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"GET {url} never served 200; last {status}: {text[:200]!r}")
        time.sleep(2.0)


def _cache_available(ag, api_id: str, budget_s: float = 900.0) -> str:
    deadline = time.monotonic() + budget_s
    while True:
        status = ag.get_stage(restApiId=api_id, stageName=_STAGE).get("cacheClusterStatus")
        if status == "AVAILABLE" or time.monotonic() > deadline:
            return status
        time.sleep(2.0)


def _method(ag, api_id: str, resource_id: str, verb: str, integration: dict,
            params: dict | None = None, template: str | None = None) -> None:
    common = {"restApiId": api_id, "resourceId": resource_id, "httpMethod": verb}
    _with_backoff(lambda: ag.put_method(authorizationType="NONE", requestParameters=params or {},
                                        **common))
    _with_backoff(lambda: ag.put_integration(**integration, **common))
    _with_backoff(lambda: ag.put_method_response(statusCode="200", **common))
    extra = {"responseTemplates": {"application/json": template}} if template else {}
    _with_backoff(lambda: ag.put_integration_response(
        statusCode="200", selectionPattern="", **extra, **common))


def _api(ctx, ag, role: str) -> tuple[str, str]:
    """A REGIONAL REST API with one /item resource; returns (api id, resource id)."""
    api_id = _with_backoff(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-cache-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": role},
    ))["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    leaf = _with_backoff(lambda: ag.create_resource(
        restApiId=api_id, parentId=root, pathPart="item"))["id"]
    return api_id, leaf


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """With stage-wide caching on, a repeated GET is answered from the cache while every POST runs
    the integration, and a declared query cache key tells values apart by letter case.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-caching.html
    """
    ag = ctx.client("apigateway")
    # The backend answers with its own request id and is never cached.
    back_id, back_leaf = _api(ctx, ag, "stage-cache-backend")
    mock = {"type": "MOCK", "requestTemplates": {"application/json": '{"statusCode": 200}'}}
    for verb in ("GET", "POST"):
        _method(ag, back_id, back_leaf, verb, mock, template=_TEMPLATE)
    _with_backoff(lambda: ag.create_deployment(restApiId=back_id, stageName="origin"))
    back_url = f"{ctx.rest_api_url(back_id, 'origin')}/item"
    _until_serving(back_url, ctx.http_verify)

    api_id, leaf = _api(ctx, ag, "stage-cache")
    key = "method.request.querystring.Color"
    _method(ag, api_id, leaf, "GET", {
        "type": "HTTP", "integrationHttpMethod": "GET", "uri": back_url,
        "requestParameters": {"integration.request.querystring.Color": key},
        "cacheKeyParameters": [key],
    }, params={key: False})
    _method(ag, api_id, leaf, "POST", {"type": "HTTP", "integrationHttpMethod": "POST",
                                       "uri": back_url})

    deployment = _with_backoff(lambda: ag.create_deployment(restApiId=api_id))["id"]
    _with_backoff(lambda: ag.create_stage(
        restApiId=api_id, stageName=_STAGE, deploymentId=deployment,
        cacheClusterEnabled=True, cacheClusterSize="0.5", tags={"sim2real": "stage-cache"},
    ))
    # Registered before the provisioning wait: a cache cluster bills by the hour.
    ctx.on_cleanup(_teardown(lambda: ag.delete_stage(restApiId=api_id, stageName=_STAGE),
                             "NotFoundException"))
    _with_backoff(lambda: ag.update_stage(
        restApiId=api_id, stageName=_STAGE,
        patchOperations=[
            {"op": "replace", "path": "/*/*/caching/enabled", "value": "true"},
            {"op": "replace", "path": "/*/*/caching/ttlInSeconds", "value": "300"},
        ],
    ))
    status = _cache_available(ag, api_id)
    assert status == "AVAILABLE", f"the 0.5 GB cache cluster settled at {status!r}"
    settings = ag.get_stage(restApiId=api_id, stageName=_STAGE).get("methodSettings", {})
    assert settings.get("*/*", {}).get("cachingEnabled") is True, (
        f"stage-wide caching is not on: methodSettings {settings!r}"
    )

    url = f"{ctx.rest_api_url(api_id, _STAGE)}/item"
    _until_serving(f"{url}?Color=warmup", ctx.http_verify)

    started = time.monotonic()
    first = _cached_rid(f"{url}?Color=red", ctx.http_verify)
    latency = time.monotonic() - started

    upper = _cached_rid(f"{url}?Color=RED", ctx.http_verify)
    assert upper != first, f"Color=RED was answered from the Color=red entry {first!r}"
    lower = _rid("GET", f"{url}?Color=red", ctx.http_verify)
    assert lower == first, f"the Color=red entry {first!r} was replaced by {lower!r}"

    # POSTs keep reaching the backend for three times as long as a GET took to be cached.
    posts = []
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        posts.append(_rid("POST", url, ctx.http_verify))
        time.sleep(2.0)
    assert len(posts) >= 2 and len(set(posts)) == len(posts), (
        f"a POST to the cached stage was answered from the cache: {posts!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
