"""create-deployment-stage-variable-value-with-a-space-renders-verbatim."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
from http.client import HTTPException

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-deployment-stage-variable-value-with-a-space-renders-verbatim"
GROUP = "deployment"
SERVICES = ["apigateway"]

_SPACED = "sea green"
_PLAIN = "sea_green"


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _answer(url, verify):
    """One GET of ``url`` as ``(status, text)``; ``None`` if the connection gave no response."""
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=15, context=_ssl_context(verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except (OSError, HTTPException):
        return None


def _served(ctx, url, budget_s=120.0):
    """The body of the first 200 ``url`` answers while a new stage comes up; raise if none does."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(budget_s, left - 60.0))
    while True:
        got = _answer(url, ctx.http_verify)
        if got is not None and got[0] == 200:
            return got[1]
        if time.monotonic() > deadline:
            raise AssertionError(f"stage {url} never served 200; last answer {got!r}")
        time.sleep(2)


def _delete_api(ag, api_id):
    """Remove the REST API, backing off a bounded number of times on the delete rate limit."""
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


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """CreateDeployment accepts a stage variable value holding a space, a character outside the
    documented value pattern, stores it as sent and renders it verbatim in a mapping template.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_CreateDeployment.html
    """
    ag = ctx.client("apigateway")
    api = ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-varvalue-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )
    api_id = api["id"]
    ctx.on_cleanup(lambda a=api_id: _delete_api(ag, a))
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
                           '{"shade": "$stageVariables.shade", "size": "$stageVariables.shade.length()"}'},
    )

    plain_id = ag.create_deployment(restApiId=api_id, stageName="plain",
                                    variables={"shade": _PLAIN})["id"]
    spaced_id = ag.create_deployment(restApiId=api_id, stageName="spaced",
                                     variables={"shade": _SPACED})["id"]
    assert all(isinstance(d, str) and d.isalnum() for d in (plain_id, spaced_id)), (
        f"CreateDeployment returned ids {plain_id!r} and {spaced_id!r}, expected alphanumeric ids"
    )
    assert plain_id != spaced_id, "two CreateDeployment calls returned one deployment id"

    stored = {s["stageName"]: (s["deploymentId"], s.get("variables"))
              for s in ag.get_stages(restApiId=api_id).get("item", [])}
    assert stored == {"plain": (plain_id, {"shade": _PLAIN}),
                      "spaced": (spaced_id, {"shade": _SPACED})}, (
        f"GetStages reads {stored!r}, expected each stage on its deployment with its value as sent"
    )

    plain = json.loads(_served(ctx, ctx.api_url(api_id, "plain")))
    assert plain == {"shade": _PLAIN, "size": str(len(_PLAIN))}, (
        f"stage 'plain' rendered {plain!r}"
    )
    spaced = json.loads(_served(ctx, ctx.api_url(api_id, "spaced")))
    assert spaced == {"shade": _SPACED, "size": str(len(_SPACED))}, (
        f"stage 'spaced' rendered {spaced!r}, expected the value with its space kept"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
