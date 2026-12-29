"""rest-api-stage-url-answers-only-while-a-stage-binds-a-deployment."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from http.client import HTTPException

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-api-stage-url-answers-only-while-a-stage-binds-a-deployment"
GROUP = "deployment"
SERVICES = ["apigateway"]


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _fetch(url, verify):
    """``(status, body)`` of one GET, or ``None`` when no HTTP answer came back."""
    req = urllib.request.Request(url, method="GET", headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15, context=_ssl_context(verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except (OSError, HTTPException):
        return None


def _await_status(ctx, url, want, budget_s=120.0):
    """Poll ``url`` until it answers ``want``; raise naming the last answer when it never does."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(budget_s, left - 60.0))
    last = None
    while True:
        last = _fetch(url, ctx.http_verify)
        if last is not None and last[0] == want:
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{url} never answered {want}; last answer was {last!r}")
        time.sleep(2)


def _drop_api(ag, api_id):
    """Delete the REST API, backing off while the per-account delete rate refuses it."""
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
            time.sleep(min(30, 4 * (attempt + 1)))


def _stage_names(ag, api_id):
    return sorted(s["stageName"] for s in ag.get_stages(restApiId=api_id).get("item", []))


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """A REST API's stage URL is Forbidden until a stage binds a deployment; a deployment alone
    serves nothing, the bound stage serves the deployed method, and deleting it stops serving.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/set-up-deployments.html
    """
    ag = ctx.client("apigateway")
    marker = ctx.unique_name("served-")
    stage = "live"

    api = ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-bindstage-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )
    api_id = api["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(ag, a))
    root = api["rootResourceId"]
    assert all(isinstance(v, str) and v.isalnum() for v in (api_id, root)), (
        f"CreateRestApi returned id {api_id!r} and root resource id {root!r}, expected alphanumeric ids"
    )

    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200")
    ag.put_integration_response(
        restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json":
                           '{"stage": "$context.stage", "marker": "' + marker + '"}'},
    )
    url = ctx.api_url(api_id, stage)

    status, body = _await_status(ctx, url, 403)
    assert json.loads(body) == {"message": "Forbidden"}, (
        f"an API with no deployment answered 403 with {body!r}, expected the Forbidden message"
    )

    deployment_id = ag.create_deployment(restApiId=api_id, description="unbound")["id"]
    assert isinstance(deployment_id, str) and deployment_id.isalnum(), (
        f"CreateDeployment returned id {deployment_id!r}, expected an alphanumeric id"
    )
    listed = {d["id"] for d in ag.get_deployments(restApiId=api_id).get("items", [])}
    assert listed == {deployment_id}, f"GetDeployments lists {sorted(listed)!r}, expected the one made"
    assert _stage_names(ag, api_id) == [], "a deployment made without a stage name created a stage"
    unbound = _fetch(url, ctx.http_verify)
    assert unbound is not None and unbound[0] == 403, (
        f"a deployment no stage references was served at {url}: {unbound!r}"
    )
    assert marker not in unbound[1], f"the unbound deployment's template ran: {unbound[1]!r}"

    ag.create_stage(restApiId=api_id, stageName=stage, deploymentId=deployment_id)
    bound = ag.get_stage(restApiId=api_id, stageName=stage)
    assert bound["deploymentId"] == deployment_id, (
        f"stage {stage!r} references {bound.get('deploymentId')!r}, expected the created deployment"
    )
    status, body = _await_status(ctx, url, 200)
    assert json.loads(body) == {"stage": stage, "marker": marker}, (
        f"the bound stage served {body!r}, expected the deployed mock template for {stage!r}"
    )

    ag.delete_stage(restApiId=api_id, stageName=stage)
    assert _stage_names(ag, api_id) == [], "GetStages still lists the deleted stage"
    status, body = _await_status(ctx, url, 403)
    assert json.loads(body) == {"message": "Forbidden"}, (
        f"the URL of a deleted stage answered 403 with {body!r}, expected the Forbidden message"
    )
    kept = {d["id"] for d in ag.get_deployments(restApiId=api_id).get("items", [])}
    assert kept == {deployment_id}, (
        f"deleting the stage changed the deployments to {sorted(kept)!r}; the deployment must remain"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
