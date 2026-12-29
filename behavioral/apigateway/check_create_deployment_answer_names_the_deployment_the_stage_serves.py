"""create-deployment-answer-names-the-deployment-the-stage-serves."""
from __future__ import annotations

import datetime
import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-deployment-answer-names-the-deployment-the-stage-serves"
GROUP = "deployments"
SERVICES = ["apigateway"]

_STAGE = "edge"
_CLOCK_SLACK = datetime.timedelta(minutes=5)


def _api_gone(ag, api_id):
    """Delete the REST API, backing off while DeleteRestApi is rate limited; not-found is done."""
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


def _fetch(url, verify):
    """(status, body) of a GET on ``url``; (None, reason) when nothing answered."""
    try:
        with urllib.request.urlopen(url, context=_ssl_context(verify), timeout=20) as resp:  # noqa: S310
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()
    except (urllib.error.URLError, OSError) as exc:
        return None, repr(exc)


def _serves(ctx, url, want_body):
    """Poll ``url`` until it answers 200 with ``want_body``: a deployment reaches the stage asynchronously."""
    left = ctx.time_left()
    budget = 150.0 if left is None else max(10.0, min(150.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        status, body = _fetch(url, ctx.http_verify)
        if status == 200 and body == want_body:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the stage never served {want_body!r} within {budget:.0f}s; last {status!r} {body!r}")
        time.sleep(2)


def _mock_answer(ag, api_id, res_id, build):
    """Set the MOCK integration response to return ``{"build": build}``; returns that body."""
    body = json.dumps({"build": build})
    ag.put_integration_response(restApiId=api_id, resourceId=res_id, httpMethod="GET", statusCode="200",
                                responseTemplates={"application/json": body})
    return body


def _check_answer(created, before, after, label):
    dep_id = created.get("id")
    assert isinstance(dep_id, str) and re.fullmatch(r"[a-z0-9]{6,10}", dep_id), (
        f"{label} CreateDeployment answered id {dep_id!r}, expected a short lowercase alphanumeric id"
    )
    stamp = created.get("createdDate")
    assert isinstance(stamp, datetime.datetime), f"{label} createdDate is {stamp!r}, expected a timestamp"
    assert before - _CLOCK_SLACK <= stamp <= after + _CLOCK_SLACK, (
        f"{label} createdDate {stamp.isoformat()} is not near the call made between "
        f"{before.isoformat()} and {after.isoformat()}"
    )
    return dep_id, stamp


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateDeployment answers the new deployment's id, description and creation time; the id is the
    one the named stage now points at and the stage serves that snapshot, and a redeploy moves both.
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-depanswer-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": "deployment-answer"},
    )["id"]
    ctx.on_cleanup(lambda a=api_id: _api_gone(ag, a))
    res_id = ag.get_resources(restApiId=api_id)["items"][0]["id"]
    ag.put_method(restApiId=api_id, resourceId=res_id, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=res_id, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=res_id, httpMethod="GET", statusCode="200")
    first_body = _mock_answer(ag, api_id, res_id, "first")

    description = f"snapshot {ctx.unique_name('d-')}"
    before = datetime.datetime.now(datetime.timezone.utc)
    first = ag.create_deployment(restApiId=api_id, stageName=_STAGE, description=description)
    after = datetime.datetime.now(datetime.timezone.utc)
    first_id, first_stamp = _check_answer(first, before, after, "the first")
    assert first.get("description") == description, (
        f"CreateDeployment answered description {first.get('description')!r}, expected {description!r}"
    )

    stage = ag.get_stage(restApiId=api_id, stageName=_STAGE)
    assert stage.get("deploymentId") == first_id, (
        f"stage {_STAGE!r} points at {stage.get('deploymentId')!r}, not the deployment CreateDeployment named"
    )
    read = ag.get_deployment(restApiId=api_id, deploymentId=first_id)
    assert (read.get("id"), read.get("description"), read.get("createdDate")) == (first_id, description, first_stamp), (
        f"GetDeployment reads id/description/createdDate {read.get('id')!r}, {read.get('description')!r}, "
        f"{read.get('createdDate')!r}; CreateDeployment answered {description!r} and {first_stamp!r}"
    )

    url = ctx.api_url(api_id, _STAGE)
    _serves(ctx, url, first_body)

    second_body = _mock_answer(ag, api_id, res_id, "second")
    before = datetime.datetime.now(datetime.timezone.utc)
    second = ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    after = datetime.datetime.now(datetime.timezone.utc)
    second_id, _ = _check_answer(second, before, after, "the second")
    assert second_id != first_id, "the redeploy answered the first deployment's id again"
    assert "description" not in second, (
        f"a deployment created without a description answered description {second.get('description')!r}"
    )

    moved = ag.get_stage(restApiId=api_id, stageName=_STAGE)
    assert moved.get("deploymentId") == second_id, (
        f"after the redeploy stage {_STAGE!r} points at {moved.get('deploymentId')!r}, not the new deployment"
    )
    _serves(ctx, url, second_body)

    listed = {}
    for page in ag.get_paginator("get_deployments").paginate(restApiId=api_id):
        for item in page["items"]:
            listed[item["id"]] = item.get("description")
    assert listed == {first_id: description, second_id: None}, (
        f"GetDeployments lists {len(listed)} deployment(s) with descriptions {sorted(map(str, listed.values()))!r}, "
        f"expected exactly the two created, the first described"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
