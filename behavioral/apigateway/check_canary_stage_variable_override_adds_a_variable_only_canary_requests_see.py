"""canary-stage-variable-override-adds-a-variable-only-canary-requests-see."""
from __future__ import annotations

import json
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "canary-stage-variable-override-adds-a-variable-only-canary-requests-see"
GROUP = "canary"
SERVICES = ["apigateway"]

_STAGE = "release"
_REPORT = ('{"tier": "$stageVariables.tier", "flavour": "$stageVariables.flavour", '
           '"deployment": "$context.deploymentId"}')


def _paced(call, attempts: int = 8):
    """Run ``call``, backing off only while the control plane answers TooManyRequestsException."""
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == attempts - 1:
                raise
            time.sleep(min(20.0, 1.5 * 2**attempt))
    raise AssertionError("no attempt was made")


def _on_missing_ok(undo, *missing: str):
    """A cleanup that accepts only the resource's own not-found codes as already deleted."""

    def cleanup() -> None:
        try:
            _paced(undo, attempts=9)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return cleanup


def _signed_get(ctx, url: str) -> dict | None:
    """The JSON of one SigV4-signed GET that answered 200; None for any other answer."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=url, headers={"Accept": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    try:
        resp = requests.get(url, headers=dict(req.headers), timeout=20, verify=ctx.http_verify)
    except requests.RequestException:
        return None
    if resp.status_code != 200:
        return None
    try:
        return json.loads(resp.text)
    except ValueError:
        return None


def _settle(ctx, url: str, wanted: dict, what: str, run_of: int = 5) -> list:
    """GET until ``run_of`` consecutive answers equal ``wanted``; raises with the last answers."""
    left = ctx.time_left()
    budget_s = 300.0 if left is None else max(5.0, min(300.0, left - 60.0))
    deadline = time.monotonic() + budget_s
    seen: list = []
    while True:
        seen.append(_signed_get(ctx, url))
        if len(seen) >= run_of and all(a == wanted for a in seen[-run_of:]):
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: no run of {run_of} answers equal to {wanted!r} in "
                                 f"{budget_s}s; last answers {seen[-run_of:]!r}")
        time.sleep(1.5)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A canary's stageVariableOverrides can add a variable the stage lacks: requests the canary serves
    see it beside the inherited stage variables, the stage's own variables never gain it, and once
    the canary is removed requests see it unset again.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/canary-release.html
    """
    ag = ctx.client("apigateway")
    api_id = _paced(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-canaryvar-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK}))["id"]
    ctx.on_cleanup(_on_missing_ok(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in _paced(lambda: ag.get_resources(restApiId=api_id))["items"]
                if r["path"] == "/")
    res = _paced(lambda: ag.create_resource(restApiId=api_id, parentId=root, pathPart="vars"))["id"]
    where = {"restApiId": api_id, "resourceId": res, "httpMethod": "GET"}
    _paced(lambda: ag.put_method(authorizationType="AWS_IAM", **where))
    _paced(lambda: ag.put_integration(
        type="MOCK", requestTemplates={"application/json": '{"statusCode": 200}'}, **where))
    _paced(lambda: ag.put_method_response(statusCode="200", **where))
    _paced(lambda: ag.put_integration_response(
        statusCode="200", selectionPattern="", responseTemplates={"application/json": _REPORT},
        **where))

    base_id = _paced(lambda: ag.create_deployment(restApiId=api_id))["id"]
    _paced(lambda: ag.create_stage(restApiId=api_id, stageName=_STAGE, deploymentId=base_id,
                                   variables={"tier": "base"}, tags={"sim2real": CHECK}))
    ctx.on_cleanup(_on_missing_ok(lambda: ag.delete_stage(restApiId=api_id, stageName=_STAGE),
                                  "NotFoundException"))
    url = f"{ctx.rest_api_url(api_id, _STAGE)}/vars"
    _settle(ctx, url, {"tier": "base", "flavour": "", "deployment": base_id},
            "the base deployment before any canary")

    canary_id = _paced(lambda: ag.create_deployment(
        restApiId=api_id, stageName=_STAGE,
        canarySettings={"percentTraffic": 100.0, "stageVariableOverrides": {"flavour": "mint"}},
    ))["id"]
    stage = _paced(lambda: ag.get_stage(restApiId=api_id, stageName=_STAGE))
    assert stage.get("variables") == {"tier": "base"}, (
        f"the canary's added variable must not join the stage's own variables; got "
        f"{stage.get('variables')!r}")
    canary = stage.get("canarySettings", {})
    assert (canary.get("deploymentId"), canary.get("stageVariableOverrides")) == (
        canary_id, {"flavour": "mint"}), f"the stage's canarySettings read {canary!r}"
    assert stage.get("deploymentId") == base_id, (
        f"the stage's own deployment must stay the base one; got {stage.get('deploymentId')!r}")

    _settle(ctx, url, {"tier": "base", "flavour": "mint", "deployment": canary_id},
            "canary-served requests with the added variable and the inherited one")

    _paced(lambda: ag.update_stage(restApiId=api_id, stageName=_STAGE,
                                   patchOperations=[{"op": "remove", "path": "/canarySettings"}]))
    _settle(ctx, url, {"tier": "base", "flavour": "", "deployment": base_id},
            "requests after the canary was removed")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
