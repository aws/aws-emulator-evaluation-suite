"""create-deployment-hyphenated-stage-variable-name-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from http.client import HTTPException

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-deployment-hyphenated-stage-variable-name-rejected"
GROUP = "deployment"
SERVICES = ["apigateway"]


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _get(url, verify):
    """``(status, body)`` of one GET, or ``None`` when the stage gave no HTTP answer."""
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15, context=_ssl_context(verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except (OSError, HTTPException):
        return None


def _poll_for(ctx, url, status, budget_s=120.0):
    """GET ``url`` until it answers ``status``; raise with the last answer if it never does."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(budget_s, left - 60.0))
    while True:
        seen = _get(url, ctx.http_verify)
        if seen is not None and seen[0] == status:
            return seen[1]
        if time.monotonic() > deadline:
            raise AssertionError(f"{url} did not answer {status}; it last answered {seen!r}")
        time.sleep(2)


def _refusal(fn):
    """``(code, message)`` of the refusal ``fn`` raises; a success is a failure of the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _remove_api(ag, api_id):
    """Delete the REST API, waiting out the account's DeleteRestApi rate with a bounded backoff."""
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "concern:data-plane", "plane:control", "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """CreateDeployment refuses a stage variable named with a hyphen with BadRequestException and
    creates no stage, though it keeps the deployment; the underscore name deploys and is rendered.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_CreateDeployment.html
    """
    ag = ctx.client("apigateway")
    api = ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-varname-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )
    api_id = api["id"]
    ctx.on_cleanup(lambda a=api_id: _remove_api(ag, a))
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
        responseTemplates={"application/json": '{"tint": "$stageVariables.tint_name"}'},
    )

    control = ag.create_deployment(restApiId=api_id, stageName="control",
                                   variables={"tint_name": "teal"})["id"]
    assert isinstance(control, str) and control.isalnum(), (
        f"CreateDeployment returned id {control!r}, expected an alphanumeric id"
    )
    got = ag.get_stage(restApiId=api_id, stageName="control")
    assert got.get("variables") == {"tint_name": "teal"}, (
        f"stage 'control' holds variables {got.get('variables')!r}, expected tint_name=teal"
    )
    body = _poll_for(ctx, ctx.api_url(api_id, "control"), 200)
    assert json.loads(body) == {"tint": "teal"}, f"stage 'control' rendered {body!r}"

    code, message = _refusal(lambda: ag.create_deployment(
        restApiId=api_id, stageName="hyphen", description="hyphen-attempt",
        variables={"tint-name": "teal"}))
    assert (code, message) == (
        "BadRequestException",
        "Invalid stage variable name: tint-name.  Please use names with only word characters.",
    ), f"a hyphenated stage variable name was refused with {(code, message)!r}"

    stages = sorted(s["stageName"] for s in ag.get_stages(restApiId=api_id).get("item", []))
    assert stages == ["control"], f"after the refusal GetStages lists {stages!r}, expected only 'control'"
    # The refusal concerns the stage: the deployment snapshot it was made with is kept, unbound.
    settle = time.monotonic() + 30
    while True:
        kept = {d["id"]: d.get("description") for d in
                ag.get_deployments(restApiId=api_id).get("items", [])}
        if len(kept) >= 2 or time.monotonic() > settle:
            break
        time.sleep(2)
    stray = sorted(set(kept) - {control})
    assert control in kept and len(stray) == 1, (
        f"after the refusal GetDeployments lists {sorted(kept)!r}; expected the control and one more"
    )
    assert isinstance(stray[0], str) and stray[0].isalnum(), (
        f"GetDeployments lists the extra deployment as {stray[0]!r}, expected an alphanumeric id"
    )
    assert kept[stray[0]] == "hyphen-attempt", (
        f"the extra deployment carries description {kept[stray[0]]!r}, not the refused call's"
    )
    refused_url = _get(ctx.api_url(api_id, "hyphen"), ctx.http_verify)
    assert refused_url is not None and refused_url[0] == 403, (
        f"the refused stage's URL answered {refused_url!r}, expected 403"
    )

    fixed = ag.create_deployment(restApiId=api_id, stageName="hyphen",
                                 variables={"tint_name": "teal"})["id"]
    assert isinstance(fixed, str) and fixed.isalnum(), (
        f"the corrected CreateDeployment returned id {fixed!r}, expected an alphanumeric id"
    )
    assert fixed not in (control, stray[0]), (
        "the corrected CreateDeployment returned the id of an earlier deployment"
    )
    stage = ag.get_stage(restApiId=api_id, stageName="hyphen")
    assert (stage["deploymentId"], stage.get("variables")) == (fixed, {"tint_name": "teal"}), (
        f"the corrected stage reads {stage.get('deploymentId')!r} with {stage.get('variables')!r}"
    )
    body = _poll_for(ctx, ctx.api_url(api_id, "hyphen"), 200)
    assert json.loads(body) == {"tint": "teal"}, f"the corrected stage rendered {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
