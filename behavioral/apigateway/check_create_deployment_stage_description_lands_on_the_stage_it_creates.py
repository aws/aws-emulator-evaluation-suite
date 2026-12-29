"""create-deployment-stage-description-lands-on-the-stage-it-creates."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-deployment-stage-description-lands-on-the-stage-it-creates"
GROUP = "deployment"
SERVICES = ["apigateway"]

_RESPONSE_TEMPLATE = '{"stage": "$context.stage", "tier": "$stageVariables.tier"}'


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_api(ag, api_id: str) -> None:
    """DeleteRestApi, waiting out the per-account delete rate with a bounded backoff."""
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
        pause = min(pause * 2, 30.0)


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _get(url: str, verify) -> tuple[int | None, str]:
    """(status, body) of one GET; a transport failure gives (None, its repr)."""
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ssl_context(verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except OSError as exc:
        return None, repr(exc)


def _serve(ctx, url: str) -> tuple[int | None, str]:
    """GET until a newly deployed stage answers 200; raises with the last answer at the deadline."""
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 90.0))
    deadline = time.monotonic() + cap
    while True:
        status, body = _get(url, ctx.http_verify)
        if status == 200:
            return status, body
        # A stage that is still coming up may answer an error or nothing at all.
        if time.monotonic() > deadline:
            raise AssertionError(f"GET {url} answered {status!r} with {body[:300]!r}")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateDeployment with stageName creates that stage carrying stageDescription and the stage
    variables, separate from the deployment's own description, and the new stage serves at once.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_CreateDeployment.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-depstage-"),
        description="sim2real stage created by a deployment",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": "deployment-stage"},
    )["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(ag, a))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"CreateRestApi id has {len(api_id)} chars"

    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root_id, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=root_id, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=root_id, httpMethod="GET",
                           statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=root_id, httpMethod="GET",
                                statusCode="200", selectionPattern="",
                                responseTemplates={"application/json": _RESPONSE_TEMPLATE})

    stage = "tierone"
    stage_text = "stage made by the first deployment"
    deployment_text = "first deployment of the root mock"
    before = {s["stageName"] for s in ag.get_stages(restApiId=api_id)["item"]}
    assert before == set(), f"a new API already lists stages {sorted(before)!r}"

    dep = ag.create_deployment(restApiId=api_id, stageName=stage, stageDescription=stage_text,
                               description=deployment_text, variables={"tier": "gold"})
    ctx.on_cleanup(_teardown(lambda a=api_id, s=stage: ag.delete_stage(restApiId=a, stageName=s),
                             "NotFoundException"))
    assert re.fullmatch(r"[a-z0-9]{6}", dep.get("id", "")), (
        f"CreateDeployment id has {len(dep.get('id', ''))} chars")
    assert dep["description"] == deployment_text, (
        f"CreateDeployment returned description {dep.get('description')!r}, "
        f"expected the deployment's own {deployment_text!r}")

    got = ag.get_stage(restApiId=api_id, stageName=stage)
    assert (got["deploymentId"], got.get("description"), got.get("variables")) == (
        dep["id"], stage_text, {"tier": "gold"}), (
        f"GetStage read deploymentId match={got['deploymentId'] == dep['id']}, "
        f"description {got.get('description')!r}, variables {got.get('variables')!r}")

    stored = ag.get_deployment(restApiId=api_id, deploymentId=dep["id"])
    assert stored.get("description") == deployment_text, (
        f"GetDeployment description {stored.get('description')!r}; the stage description "
        f"must not replace the deployment's")

    listed = {s["stageName"] for s in
              ag.get_stages(restApiId=api_id, deploymentId=dep["id"])["item"]}
    assert listed == {stage}, f"GetStages for the deployment listed {sorted(listed)!r}"

    status, body = _serve(ctx, ctx.rest_api_url(api_id, stage))
    assert json.loads(body) == {"stage": stage, "tier": "gold"}, (
        f"the stage served {status} with body {body[:300]!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
