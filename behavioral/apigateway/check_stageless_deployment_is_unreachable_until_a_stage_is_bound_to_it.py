"""stageless-deployment-is-unreachable-until-a-stage-is-bound-to-it."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stageless-deployment-is-unreachable-until-a-stage-is-bound-to-it"
GROUP = "deployment"
SERVICES = ["apigateway"]

_STAGE = "prod"


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _fetch(url: str, verify):
    """One GET; (status, body) for any HTTP answer, (None, reason) when nothing answered."""
    try:
        with urllib.request.urlopen(url, context=_ssl_context(verify), timeout=20) as resp:  # noqa: S310
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode()
    except (urllib.error.URLError, OSError) as err:
        return None, repr(err)


def _until(ctx, url: str, done) -> tuple:
    """Poll ``url`` until ``done(answer)``: a new API's host and a new stage come up shortly after."""
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        got = _fetch(url, ctx.http_verify)
        if done(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{url} never reached the awaited answer within {cap:.0f}s; last {got!r}")
        time.sleep(2)


def _drop_api(ag, api_id: str) -> None:
    """DeleteRestApi is paced per account, so a throttled delete backs off and tries again."""
    pause = 2.0
    for attempt in range(10):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as err:
            code = err.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _drop_stage(ag, api_id: str) -> None:
    try:
        ag.delete_stage(restApiId=api_id, stageName=_STAGE)
    except ClientError as err:
        if err.response["Error"]["Code"] != "NotFoundException":
            raise


def _mock_get(ag, api_id: str, resource_id: str, release: str) -> None:
    """GET answered by a MOCK integration whose 200 body carries ``release``."""
    ag.put_method(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                  authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=resource_id, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                           statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=resource_id, httpMethod="GET",
                                statusCode="200",
                                responseTemplates={"application/json": json.dumps({"release": release})})


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A deployment created without a stage name serves nothing (403 Forbidden at the stage path);
    once a stage names it, that stage serves it, and a later stageless deployment changes nothing
    the stage serves until the stage is repointed at it.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/set-up-deployments.html
    """
    ag = ctx.client("apigateway", config=Config(retries={"mode": "standard", "max_attempts": 8}))
    deleter = ctx.client("apigateway", config=Config(retries={"max_attempts": 1}))
    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-stageless-"),
                                description="sim2real stageless deployment",
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda: _drop_api(deleter, api_id))

    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    leaf = ag.create_resource(restApiId=api_id, parentId=root, pathPart="release")["id"]
    _mock_get(ag, api_id, leaf, "first")

    first = ag.create_deployment(restApiId=api_id, description="first")
    first_id = first["id"]
    assert ag.get_stages(restApiId=api_id)["item"] == [], "a deployment with no stageName made a stage"
    read = ag.get_deployment(restApiId=api_id, deploymentId=first_id)
    assert (read["id"], read.get("description")) == (first_id, "first"), (
        f"GetDeployment of the stageless deployment read {read!r}"
    )

    url = f"{ctx.api_url(api_id, _STAGE)}/release"
    refused = _until(ctx, url, lambda got: got[0] is not None)
    assert refused[0] == 403 and json.loads(refused[1]) == {"message": "Forbidden"}, (
        f"the stage path of a stageless deployment answered {refused!r}"
    )

    ag.create_stage(restApiId=api_id, stageName=_STAGE, deploymentId=first_id,
                    tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: _drop_stage(ag, api_id))
    first_body = (200, json.dumps({"release": "first"}))
    _until(ctx, url, lambda got: got == first_body)

    ag.put_integration_response(restApiId=api_id, resourceId=leaf, httpMethod="GET",
                                statusCode="200",
                                responseTemplates={"application/json": json.dumps({"release": "second"})})
    second_id = ag.create_deployment(restApiId=api_id, description="second")["id"]
    assert second_id != first_id, f"the second deployment reused id {second_id!r}"
    pointer = ag.get_stage(restApiId=api_id, stageName=_STAGE)["deploymentId"]
    assert pointer == first_id, f"a stageless deployment moved stage {_STAGE} to {pointer!r}"
    for _ in range(3):
        held = _fetch(url, ctx.http_verify)
        assert held == first_body, (
            f"the stage served {held!r} while still bound to the first deployment"
        )

    ag.update_stage(restApiId=api_id, stageName=_STAGE,
                    patchOperations=[{"op": "replace", "path": "/deploymentId", "value": second_id}])
    second_body = (200, json.dumps({"release": "second"}))
    _until(ctx, url, lambda got: got == second_body)
    pointer = ag.get_stage(restApiId=api_id, stageName=_STAGE)["deploymentId"]
    assert pointer == second_id, f"after the repoint stage {_STAGE} reads {pointer!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
