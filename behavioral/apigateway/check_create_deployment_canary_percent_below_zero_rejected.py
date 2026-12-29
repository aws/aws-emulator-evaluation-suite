"""create-deployment-canary-percent-below-zero-rejected."""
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

CHECK = "create-deployment-canary-percent-below-zero-rejected"
GROUP = "deployments-stages"
SERVICES = ["apigateway"]
_API_ID = re.compile(r"[a-z0-9]{10}")
_SUB_ID = re.compile(r"[a-z0-9]{1,10}")


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _rejection(fn):
    """The (code, message) pair of the ClientError fn() raises; success is a failure."""
    try:
        value = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call should have been refused; it returned {value!r}")


def _api_gone(ag, api_id):
    """Delete the REST API, pausing through TooManyRequestsException up to 8 tries."""
    pause = 2.0
    for attempt in range(8):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)


def _hit(url, verify):
    """One GET as (status, body); (None, reason) when no HTTP response arrived."""
    try:
        with urllib.request.urlopen(  # noqa: S310
            urllib.request.Request(url, method="GET"), context=_ssl_context(verify), timeout=20
        ) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", "replace")
    except (OSError, http.client.HTTPException) as err:
        return None, repr(err)


def _until_served(ctx, url, body, budget_s=150.0):
    """GET until 200 with `body`, bounded by the budget; raise with the last answer."""
    left = ctx.time_left()
    cap = budget_s if left is None else max(5.0, min(budget_s, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        answer = _hit(url, ctx.http_verify)
        if answer == (200, body):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{url} answered {answer!r}, never 200 {body!r}")
        time.sleep(2.0)


def _body_for(ag, api_id, leaf, version):
    text = json.dumps({"version": version})
    ag.put_integration_response(
        restApiId=api_id, resourceId=leaf, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": text},
    )
    return text


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateDeployment refuses canarySettings.percentTraffic -0.5 with BadRequestException; 0.0 is
    accepted, routes no request to the canary, and raising it to 100 then serves the canary.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/canary-release.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-agw-canarylo-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda a=api_id: _api_gone(ag, a))
    assert _API_ID.fullmatch(api_id), f"REST API id {api_id!r} is not 10 lowercase alphanumerics"

    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    leaf = ag.create_resource(restApiId=api_id, parentId=root, pathPart="ver")["id"]
    assert _SUB_ID.fullmatch(root) and _SUB_ID.fullmatch(leaf) and root != leaf, (
        f"resource ids are not distinct lowercase alphanumerics: root={root!r} leaf={leaf!r}"
    )
    ag.put_method(restApiId=api_id, resourceId=leaf, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(
        restApiId=api_id, resourceId=leaf, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    ag.put_method_response(restApiId=api_id, resourceId=leaf, httpMethod="GET", statusCode="200")

    stage = "main"
    stable = _body_for(ag, api_id, leaf, "stable")
    base = ag.create_deployment(restApiId=api_id, stageName=stage)["id"]
    assert _SUB_ID.fullmatch(base), f"deployment id {base!r} is not lowercase alphanumeric"
    url = f"{ctx.rest_api_url(api_id, stage)}/ver"
    _until_served(ctx, url, stable)

    trial = _body_for(ag, api_id, leaf, "trial")
    under = -0.5
    code, message = _rejection(lambda: ag.create_deployment(
        restApiId=api_id, stageName=stage, canarySettings={"percentTraffic": under},
    ))
    assert (code, message) == (
        "BadRequestException",
        "Invalid deployment content specified.CanaryPercentageTraffic should be between 0.0 and"
        f" 100.0 but was {under}",
    ), f"percentTraffic {under} answered {code!r} {message!r}"
    stage_now = ag.get_stage(restApiId=api_id, stageName=stage)
    assert stage_now["deploymentId"] == base and "canarySettings" not in stage_now, (
        f"the refused request altered the stage; canarySettings={stage_now.get('canarySettings')!r}"
    )
    listed = {d["id"] for d in ag.get_deployments(restApiId=api_id).get("items", [])}
    assert listed == {base}, f"{len(listed)} deployments exist after the refusal, expected only the base"

    canary = ag.create_deployment(
        restApiId=api_id, stageName=stage, canarySettings={"percentTraffic": 0.0},
    )["id"]
    assert _SUB_ID.fullmatch(canary) and canary != base, (
        f"the canary deployment id {canary!r} is malformed or repeats the base id"
    )
    settings = ag.get_stage(restApiId=api_id, stageName=stage).get("canarySettings") or {}
    assert settings.get("deploymentId") == canary and settings.get("percentTraffic") == 0.0, (
        f"after the 0.0 canary: percentTraffic={settings.get('percentTraffic')!r}, "
        f"names the new deployment={settings.get('deploymentId') == canary}"
    )
    answers = [_hit(url, ctx.http_verify) for _ in range(5)]
    assert answers == [(200, stable)] * 5, f"a 0% canary stage answered {answers!r}"

    ag.update_stage(
        restApiId=api_id, stageName=stage,
        patchOperations=[{"op": "replace", "path": "/canarySettings/percentTraffic", "value": "100"}],
    )
    _until_served(ctx, url, trial)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
