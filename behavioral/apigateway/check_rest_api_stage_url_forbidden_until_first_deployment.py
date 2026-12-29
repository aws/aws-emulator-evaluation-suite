"""rest-api-stage-url-forbidden-until-first-deployment."""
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

CHECK = "rest-api-stage-url-forbidden-until-first-deployment"
GROUP = "deployments-stages"
SERVICES = ["apigateway"]
_API_ID = re.compile(r"[a-z0-9]{10}")
_SUB_ID = re.compile(r"[a-z0-9]{1,10}")


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a success fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _remove_api(ag, api_id):
    """DeleteRestApi, waiting out its per-account throttle a bounded number of times."""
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


def _fetch(url, verify):
    """(status, body) of a GET; (None, reason) when no HTTP answer came back."""
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, context=_ssl_context(verify), timeout=20) as resp:  # noqa: S310
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", "replace")
    except (OSError, http.client.HTTPException) as err:
        return None, repr(err)


def _until_body(ctx, url, want, budget_s=150.0):
    """GET url until it answers 200 with body `want`; raise with the last answer otherwise."""
    left = ctx.time_left()
    cap = budget_s if left is None else max(5.0, min(budget_s, left - 60.0))
    deadline = time.monotonic() + cap
    last = None
    while True:
        last = _fetch(url, ctx.http_verify)
        if last[0] == 200 and last[1] == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{url} never served {want!r}; last answer {last!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A REST API with a fully wired method is not invocable before it is deployed: the stage URL
    answers 403 Forbidden and GetStage NotFoundException, and the first deployment makes it serve.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/how-to-deploy-api.html
    """
    ag = ctx.client("apigateway")
    stage = "edge"
    marker = ctx.unique_name("undeployed")

    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-agw-undeployed-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda a=api_id: _remove_api(ag, a))
    assert _API_ID.fullmatch(api_id), f"REST API id {api_id!r} is not 10 lowercase alphanumerics"

    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    leaf = ag.create_resource(restApiId=api_id, parentId=root, pathPart="probe")["id"]
    assert _SUB_ID.fullmatch(root) and _SUB_ID.fullmatch(leaf) and root != leaf, (
        f"resource ids are not distinct lowercase alphanumerics: root={root!r} leaf={leaf!r}"
    )
    ag.put_method(restApiId=api_id, resourceId=leaf, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(
        restApiId=api_id, resourceId=leaf, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    ag.put_method_response(restApiId=api_id, resourceId=leaf, httpMethod="GET", statusCode="200")
    body = json.dumps({"marker": marker})
    ag.put_integration_response(
        restApiId=api_id, resourceId=leaf, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": body},
    )

    # The method is wired, as TestInvokeMethod shows, yet nothing is deployed.
    tested = ag.test_invoke_method(restApiId=api_id, resourceId=leaf, httpMethod="GET")
    assert tested["status"] == 200 and tested["body"] == body, (
        f"TestInvokeMethod answered {tested['status']!r} {tested.get('body')!r}, expected 200 {body!r}"
    )

    stages = ag.get_stages(restApiId=api_id).get("item", [])
    assert stages == [], f"a never-deployed API listed stages {[s.get('stageName') for s in stages]!r}"
    code, message = _refusal(lambda: ag.get_stage(restApiId=api_id, stageName=stage))
    assert (code, message) == ("NotFoundException", "Invalid stage identifier specified"), (
        f"GetStage on a never-deployed API answered {code!r} {message!r}"
    )

    url = f"{ctx.rest_api_url(api_id, stage)}/probe"
    status, text = _fetch(url, ctx.http_verify)
    assert status == 403, f"GET of the undeployed stage URL answered {status!r} {text!r}, expected 403"
    assert json.loads(text) == {"message": "Forbidden"}, (
        f"the undeployed stage URL answered body {text!r}, expected the Forbidden message"
    )

    deployment = ag.create_deployment(restApiId=api_id, stageName=stage)["id"]
    assert _SUB_ID.fullmatch(deployment), f"deployment id {deployment!r} is not lowercase alphanumeric"
    _until_body(ctx, url, body)

    read = ag.get_stage(restApiId=api_id, stageName=stage)
    assert read["deploymentId"] == deployment, (
        f"stage {stage!r} points at a deployment other than the one just created: {read['deploymentId']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
