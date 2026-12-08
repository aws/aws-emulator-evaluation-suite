"""canary-without-stage-cache-reaches-the-backend-with-its-variable-override."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "canary-without-stage-cache-reaches-the-backend-with-its-variable-override"
GROUP = "canary"
SERVICES = ["apigateway"]

_STAGE = "live"
# The origin stamps each answer with its own request id: a repeat id means a cached answer.
_ORIGIN_TEMPLATE = '{"rid": "$context.requestId"}'
_FRONT_TEMPLATE = '{"release": "$stageVariables.release", "rid": $input.json(\'$.rid\')}'


def _throttled(fn, attempts: int = 8):
    """Run ``fn``, retrying only TooManyRequestsException with a bounded backoff."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == attempts - 1:
                raise
            time.sleep(min(8.0, 1.0 * 2**attempt))
    raise AssertionError("unreachable")


def _undo(fn, *missing: str):
    def run_it() -> None:
        try:
            _throttled(fn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return run_it


def _answer(url: str, verify) -> dict:
    resp = requests.get(url, timeout=20, verify=verify)
    assert resp.status_code == 200, f"GET {url} answered {resp.status_code}: {resp.text[:200]!r}"
    return json.loads(resp.text)


def _poll(url: str, verify, done, what: str, budget_s: float = 240.0) -> list[dict]:
    """GET ``url`` until ``done(answers so far)`` holds; returns the answers."""
    deadline = time.monotonic() + budget_s
    seen: list[dict] = []
    while True:
        try:
            seen.append(_answer(url, verify))
        except (AssertionError, requests.ConnectionError):
            seen.append({})
        if done(seen):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not seen in {budget_s}s; last answers {seen[-3:]!r}")
        time.sleep(2.0)


def _repeated(seen: list[dict]) -> bool:
    return len(seen) >= 2 and bool(seen[-1]) and seen[-1] == seen[-2]


def _rest_api(ctx, ag, purpose: str) -> tuple[str, str]:
    api_id = _throttled(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-canary-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": purpose},
    ))["id"]
    ctx.on_cleanup(_undo(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = _throttled(lambda: ag.create_resource(restApiId=api_id, parentId=root,
                                                pathPart="answer"))["id"]
    return api_id, res


def _get_method(ag, api_id: str, res: str, integration: dict, template: str) -> None:
    common = {"restApiId": api_id, "resourceId": res, "httpMethod": "GET"}
    _throttled(lambda: ag.put_method(authorizationType="NONE", **common))
    _throttled(lambda: ag.put_integration(**integration, **common))
    _throttled(lambda: ag.put_method_response(statusCode="200", **common))
    _throttled(lambda: ag.put_integration_response(
        statusCode="200", selectionPattern="", responseTemplates={"application/json": template},
        **common))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """On a cached stage a 100% canary with useStageCache false answers every request from the
    backend with its stageVariableOverrides applied, while base traffic was served from the cache.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/canary-release.html
    """
    ag = ctx.client("apigateway")
    origin_id, origin_res = _rest_api(ctx, ag, "canary-origin")
    _get_method(ag, origin_id, origin_res,
                {"type": "MOCK", "requestTemplates": {"application/json": '{"statusCode": 200}'}},
                _ORIGIN_TEMPLATE)
    _throttled(lambda: ag.create_deployment(restApiId=origin_id, stageName="origin"))
    origin_url = f"{ctx.rest_api_url(origin_id, 'origin')}/answer"
    _poll(origin_url, ctx.http_verify, lambda s: bool(s[-1]), "the origin serving")

    front_id, front_res = _rest_api(ctx, ag, "canary-front")
    _get_method(ag, front_id, front_res,
                {"type": "HTTP", "integrationHttpMethod": "GET", "uri": origin_url},
                _FRONT_TEMPLATE)
    base_deployment = _throttled(lambda: ag.create_deployment(restApiId=front_id))["id"]
    _throttled(lambda: ag.create_stage(
        restApiId=front_id, stageName=_STAGE, deploymentId=base_deployment,
        variables={"release": "base"}, cacheClusterEnabled=True, cacheClusterSize="0.5",
        tags={"sim2real": "canary-front"},
    ))
    # Registered before the provisioning wait: a cache cluster bills by the hour.
    ctx.on_cleanup(_undo(lambda: ag.delete_stage(restApiId=front_id, stageName=_STAGE),
                         "NotFoundException"))
    _throttled(lambda: ag.update_stage(restApiId=front_id, stageName=_STAGE, patchOperations=[
        {"op": "replace", "path": "/answer/GET/caching/enabled", "value": "true"},
        {"op": "replace", "path": "/answer/GET/caching/ttlInSeconds", "value": "3600"},
    ]))
    deadline = time.monotonic() + 900
    while True:
        cache = ag.get_stage(restApiId=front_id, stageName=_STAGE).get("cacheClusterStatus")
        if cache == "AVAILABLE":
            break
        assert time.monotonic() < deadline, f"the cache cluster settled at {cache!r}"
        time.sleep(2.0)

    url = f"{ctx.rest_api_url(front_id, _STAGE)}/answer"
    started = time.monotonic()
    base = _poll(url, ctx.http_verify, _repeated, "a base answer served from the cache")[-1]
    latency = time.monotonic() - started
    assert base["release"] == "base", f"the base deployment answered {base!r}"

    _throttled(lambda: ag.create_deployment(
        restApiId=front_id, stageName=_STAGE,
        canarySettings={"percentTraffic": 100.0, "useStageCache": False,
                        "stageVariableOverrides": {"release": "canary"}},
    ))
    # The new canary reaches every gateway node in turn: wait for a run of canary answers.
    _poll(url, ctx.http_verify,
          lambda s: len(s) >= 5 and all(a.get("release") == "canary" for a in s[-5:]),
          "five consecutive answers from the canary")
    canary = []
    window_end = time.monotonic() + max(10.0, 3 * latency)
    while time.monotonic() < window_end:
        canary.append(_answer(url, ctx.http_verify))
        time.sleep(2.0)
    releases = sorted({a["release"] for a in canary})
    assert releases == ["canary"], (
        f"{len(canary)} answers after the canary took over carried releases {releases!r}"
    )
    rids = [a["rid"] for a in canary]
    repeats = len(rids) - len(set(rids))
    assert len(rids) >= 2 and repeats == 0, (
        f"{repeats} of {len(rids)} canary answers repeated a backend request id (served from cache)"
    )
    assert base["rid"] not in rids, (
        f"{rids.count(base['rid'])} of {len(rids)} canary answers carried the cached base answer"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
