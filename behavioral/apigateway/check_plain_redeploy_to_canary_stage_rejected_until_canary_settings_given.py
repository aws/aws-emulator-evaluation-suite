"""plain-redeploy-to-canary-stage-rejected-until-canary-settings-given."""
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

CHECK = "plain-redeploy-to-canary-stage-rejected-until-canary-settings-given"
GROUP = "canary-release"
SERVICES = ["apigateway"]

_STAGE = "live"


def _throttled(fn, attempts: int = 8):
    """fn() again after TooManyRequestsException, the control-plane rate limit, with backoff."""
    pause = 2.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == attempts - 1:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 20.0)
    raise AssertionError("unreachable")


def _drop_api(ag, api_id: str) -> None:
    """DeleteRestApi; NotFoundException means it is already gone, anything else raises."""
    try:
        _throttled(lambda: ag.delete_rest_api(restApiId=api_id), attempts=10)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _refusal(fn):
    """(code, message) of the error fn() raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but answered {result!r}")


def _answer(ag, api_id: str, root: str, release: str) -> None:
    """The root GET's MOCK integration answers 200 with a body naming ``release``."""
    ag.put_integration_response(
        restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": json.dumps({"release": release})},
    )


def _deployment_ids(ag, api_id: str) -> set:
    pages = ag.get_paginator("get_deployments").paginate(restApiId=api_id)
    return {d["id"] for page in pages for d in page.get("items", [])}


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _get(url: str, verify):
    """(status, body) of one GET; (None, reason) when no HTTP answer came back."""
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, context=_ssl_context(verify), timeout=20) as resp:  # noqa: S310
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except (OSError, http.client.HTTPException) as exc:
        return None, repr(exc)


def _served_release(ctx, url: str, want: str, budget_s: float = 120.0):
    """Poll the stage until a 200 names release ``want``; raise quoting the last answer."""
    left = ctx.time_left()
    budget = budget_s if left is None else max(5.0, min(budget_s, left - 60.0))
    deadline = time.monotonic() + budget
    last = None
    while True:
        status, body = _get(url, ctx.http_verify)
        if status == 200:
            try:
                last = json.loads(body).get("release")
            except ValueError:
                last = body
            if last == want:
                return last
        else:
            last = (status, body[:200])
        if time.monotonic() > deadline:
            raise AssertionError(f"the stage never served release {want!r}; last answer {last!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A CreateDeployment without canarySettings to a canary-enabled stage is BadRequestException
    and changes nothing; with canarySettings it moves only the canary to the changed API.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/create-canary-deployment.html
    """
    ag = ctx.client("apigateway")
    api = _throttled(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-canary-redeploy"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))
    api_id = api["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(ag, a))
    assert re.fullmatch(r"[a-z0-9]{6,10}", api_id), f"CreateRestApi answered id {api_id!r}"
    root = api["rootResourceId"]

    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(
        restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    ag.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200")
    _answer(ag, api_id, root, "first")
    base = _throttled(lambda: ag.create_deployment(restApiId=api_id, stageName=_STAGE))["id"]
    assert re.fullmatch(r"[a-z0-9]{6,10}", base), f"CreateDeployment answered id {base!r}"

    # A canary added to the stage on its existing deployment, with all traffic routed to it.
    ag.update_stage(
        restApiId=api_id, stageName=_STAGE,
        patchOperations=[{"op": "replace", "path": "/canarySettings/percentTraffic", "value": "100.0"}],
    )
    enabled = ag.get_stage(restApiId=api_id, stageName=_STAGE)
    pair = (enabled.get("deploymentId"), enabled.get("canarySettings", {}).get("deploymentId"))
    assert pair == (base, base), (
        f"a canary enabled on the stage reads (stage is base: {pair[0] == base}, "
        f"canary is base: {pair[1] == base}); expected both on the stage's own deployment"
    )
    url = ctx.rest_api_url(api_id, _STAGE)
    _served_release(ctx, url, "first")

    # Change the API, then redeploy to the same stage without canarySettings.
    _answer(ag, api_id, root, "second")
    got = _refusal(lambda: ag.create_deployment(restApiId=api_id, stageName=_STAGE))
    want = (
        "BadRequestException",
        f"Invalid deployment content specified.Non canary deployment not supported on stage "
        f"{_STAGE} because Canary is enabled. Provide CanarySettings in deploymentInput.",
    )
    assert got == want, f"a plain redeploy to the canary stage answered {got!r}, expected {want!r}"

    after = ag.get_stage(restApiId=api_id, stageName=_STAGE)
    kept = (after.get("deploymentId"), after.get("canarySettings", {}).get("deploymentId"))
    assert kept == (base, base), (
        f"the refused redeploy moved the stage (stage is base: {kept[0] == base}, "
        f"canary is base: {kept[1] == base})"
    )
    left_behind = _deployment_ids(ag, api_id)
    assert left_behind == {base}, f"the refused redeploy left {len(left_behind)} deployments, expected 1"
    _served_release(ctx, url, "first")

    # The same redeploy carrying canarySettings is accepted and moves the canary alone.
    fresh = _throttled(lambda: ag.create_deployment(
        restApiId=api_id, stageName=_STAGE, canarySettings={"percentTraffic": 100.0},
    ))["id"]
    assert re.fullmatch(r"[a-z0-9]{6,10}", fresh), f"CreateDeployment answered id {fresh!r}"
    stage = ag.get_stage(restApiId=api_id, stageName=_STAGE)
    canary = stage.get("canarySettings") or {}
    moved = (stage.get("deploymentId"), canary.get("deploymentId"), canary.get("percentTraffic"))
    assert moved == (base, fresh, 100.0), (
        f"after the canary redeploy the stage reads (stage is base: {moved[0] == base}, "
        f"canary is new: {moved[1] == fresh}, percentTraffic {moved[2]!r}); "
        f"expected only the canary to move, at 100.0"
    )
    _served_release(ctx, url, "second")

    # With no canary traffic the production release still serves the original API.
    ag.update_stage(
        restApiId=api_id, stageName=_STAGE,
        patchOperations=[{"op": "replace", "path": "/canarySettings/percentTraffic", "value": "0.0"}],
    )
    _served_release(ctx, url, "first")
    final = _deployment_ids(ag, api_id)
    assert final == {base, fresh}, f"the API lists {len(final)} deployments; expected the two made"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
