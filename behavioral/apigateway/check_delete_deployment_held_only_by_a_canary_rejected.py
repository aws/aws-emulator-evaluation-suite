"""delete-deployment-held-only-by-a-canary-rejected."""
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

CHECK = "delete-deployment-held-only-by-a-canary-rejected"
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
    """DeleteDeployment of the deployment only a stage's canary points at is refused and the canary
    keeps serving it; once the canary is removed from the stage the same delete succeeds.
    """
    ag = ctx.client("apigateway")
    api = _throttled(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-canary-held"),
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
    _answer(ag, api_id, root, "base")
    base = _throttled(lambda: ag.create_deployment(restApiId=api_id, stageName=_STAGE))["id"]
    assert re.fullmatch(r"[a-z0-9]{6,10}", base), f"CreateDeployment answered id {base!r}"
    _answer(ag, api_id, root, "trial")
    trial = _throttled(lambda: ag.create_deployment(
        restApiId=api_id, stageName=_STAGE, canarySettings={"percentTraffic": 100.0},
    ))["id"]
    assert re.fullmatch(r"[a-z0-9]{6,10}", trial), f"CreateDeployment answered id {trial!r}"
    stage = ag.get_stage(restApiId=api_id, stageName=_STAGE)
    pair = (stage.get("deploymentId"), stage.get("canarySettings", {}).get("deploymentId"))
    assert pair == (base, trial), (
        f"the stage reads (stage is base: {pair[0] == base}, canary is trial: {pair[1] == trial})"
    )
    url = ctx.rest_api_url(api_id, _STAGE)
    _served_release(ctx, url, "trial")

    got = _refusal(lambda: ag.delete_deployment(restApiId=api_id, deploymentId=trial))
    want = (
        "BadRequestException",
        "Active stages with canary settings pointing to this deployment must be moved or deleted",
    )
    assert got == want, f"deleting the canary's deployment answered {got!r}, expected {want!r}"

    held = ag.get_deployment(restApiId=api_id, deploymentId=trial)
    assert held.get("id") == trial, "the refused delete left the canary's deployment unreadable"
    still = ag.get_stage(restApiId=api_id, stageName=_STAGE).get("canarySettings", {})
    assert still.get("deploymentId") == trial, "the refused delete detached the stage's canary"
    _served_release(ctx, url, "trial")

    # Removing the canary releases the deployment, and the identical delete now succeeds.
    ag.update_stage(
        restApiId=api_id, stageName=_STAGE,
        patchOperations=[{"op": "remove", "path": "/canarySettings"}],
    )
    removed = ag.get_stage(restApiId=api_id, stageName=_STAGE)
    assert "canarySettings" not in removed, f"the stage still reads {removed.get('canarySettings')!r}"
    ag.delete_deployment(restApiId=api_id, deploymentId=trial)
    gone = _refusal(lambda: ag.get_deployment(restApiId=api_id, deploymentId=trial))
    assert gone == ("NotFoundException", "Invalid Deployment identifier specified"), (
        f"reading the deleted deployment answered {gone!r}"
    )
    _served_release(ctx, url, "base")
    ids = _deployment_ids(ag, api_id)
    assert ids == {base}, f"the API lists {len(ids)} deployments after the delete; expected 1"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
