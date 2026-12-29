"""redeploy-with-hyphenated-variable-name-rejected-while-live-stage-keeps-its-snapshot."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from http.client import HTTPException

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "redeploy-with-hyphenated-variable-name-rejected-while-live-stage-keeps-its-snapshot"
GROUP = "deployment"
SERVICES = ["apigateway"]


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _read_stage_url(url, verify):
    """``(status, text)`` for a GET of the stage, or ``None`` when no HTTP response arrived."""
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15, context=_ssl_context(verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except (OSError, HTTPException):
        return None


def _until_served(ctx, url, want, budget_s=120.0):
    """Poll the stage until it serves the JSON document ``want``; raise quoting the last answer."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(budget_s, left - 60.0))
    while True:
        seen = _read_stage_url(url, ctx.http_verify)
        if seen is not None and seen[0] == 200:
            try:
                if json.loads(seen[1]) == want:
                    return
            except ValueError:
                pass
        if time.monotonic() > deadline:
            raise AssertionError(f"{url} never served {want!r}; last answer {seen!r}")
        time.sleep(2)


def _refused(fn):
    """The ``(code, message)`` ``fn`` is refused with; it raises when ``fn`` succeeds instead."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, got a successful answer {out!r}")


def _teardown_api(ag, api_id):
    """Delete the REST API; a throttled delete is retried a bounded number of times."""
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


def _mock_answer(ag, api_id, root, revision):
    ag.put_integration_response(
        restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json":
                           '{"rev": "' + revision + '", "tint": "$stageVariables.tint_name"}'},
    )


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:control", "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """A redeploy to a live stage with a hyphenated variable name is refused with
    BadRequestException; the stage keeps its deployment, variables and served snapshot.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/set-up-deployments.html
    """
    ag = ctx.client("apigateway")
    api = ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-redeploy-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )
    api_id = api["id"]
    ctx.on_cleanup(lambda a=api_id: _teardown_api(ag, a))
    root = api["rootResourceId"]
    assert all(isinstance(v, str) and v.isalnum() for v in (api_id, root)), (
        f"CreateRestApi returned id {api_id!r} and root resource id {root!r}, expected alphanumeric ids"
    )
    url = ctx.api_url(api_id, "live")

    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200")
    _mock_answer(ag, api_id, root, "first")

    first = ag.create_deployment(restApiId=api_id, stageName="live",
                                 variables={"tint_name": "teal"})["id"]
    assert isinstance(first, str) and first.isalnum(), f"CreateDeployment returned id {first!r}"
    _until_served(ctx, url, {"rev": "first", "tint": "teal"})

    _mock_answer(ag, api_id, root, "second")
    code, message = _refused(lambda: ag.create_deployment(
        restApiId=api_id, stageName="live",
        variables={"tint_name": "coral", "tint-name": "coral"}))
    assert (code, message) == (
        "BadRequestException",
        "Invalid stage variable name: tint-name.  Please use names with only word characters.",
    ), f"the redeploy with a hyphenated variable name was refused with {(code, message)!r}"

    live = ag.get_stage(restApiId=api_id, stageName="live")
    assert (live["deploymentId"], live.get("variables")) == (first, {"tint_name": "teal"}), (
        f"after the refusal stage 'live' reads {live.get('deploymentId')!r} with "
        f"{live.get('variables')!r}; expected the first deployment and tint_name=teal"
    )
    still = _read_stage_url(url, ctx.http_verify)
    assert still is not None and still[0] == 200 and json.loads(still[1]) == {
        "rev": "first", "tint": "teal"}, (
        f"after the refused redeploy the stage answered {still!r}, expected the first snapshot"
    )

    second = ag.create_deployment(restApiId=api_id, stageName="live",
                                  variables={"tint_name": "coral"})["id"]
    assert isinstance(second, str) and second.isalnum(), f"CreateDeployment returned id {second!r}"
    assert second != first, "the accepted redeploy returned the first deployment's id"
    live = ag.get_stage(restApiId=api_id, stageName="live")
    assert (live["deploymentId"], live.get("variables")) == (second, {"tint_name": "coral"}), (
        f"after the accepted redeploy stage 'live' reads {live.get('deploymentId')!r} with "
        f"{live.get('variables')!r}"
    )
    _until_served(ctx, url, {"rev": "second", "tint": "coral"})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
