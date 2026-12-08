"""put-gateway-response-needs-an-existing-api-and-a-redeploy-to-reach-the-stage."""
from __future__ import annotations

import hashlib
import json
import re
import time

import requests
from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-gateway-response-needs-an-existing-api-and-a-redeploy-to-reach-the-stage"
GROUP = "gateway-responses"
SERVICES = ["apigateway"]

_API_ID = re.compile(r"[a-z0-9]{10}")
_RESOURCE_ID = re.compile(r"[a-z0-9]{6,10}")
_DEPLOYMENT_ID = re.compile(r"[a-z0-9]{6}")
_TEMPLATE = '{"refusal":"$context.error.responseType"}'


def _refused(call):
    """The (code, message) ``call`` is refused with; an unexpected success raises."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but answered {answer!r}")


def _drop_api(ag, api_id):
    """Delete the REST API, backing off while the per-account DeleteRestApi rate throttles it."""
    pause = 2.0
    for attempt in range(10):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 20.0)


def _keys(ctx):
    env = ctx.subprocess_env()
    assert env.get("AWS_ACCESS_KEY_ID") and env.get("AWS_SECRET_ACCESS_KEY"), (
        "the run supplied no signing keys"
    )
    return Credentials(
        env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN")
    )


def _fetch(ctx, url, creds=None):
    """GET ``url``, signed when ``creds`` is given: (status, headers, text), None if unreachable."""
    req = AWSRequest(method="GET", url=url)
    if creds is not None:
        SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    try:
        resp = requests.get(url, headers=dict(req.headers.items()), timeout=20,
                            verify=ctx.http_verify)
    except requests.ConnectionError as exc:
        return None, {}, f"unreachable: {type(exc).__name__}"
    return resp.status_code, {k.lower(): v for k, v in resp.headers.items()}, resp.text


def _wait_for(ctx, probe, accept, what, budget_s=180.0):
    """Poll ``probe()`` with backoff until ``accept`` holds; raise with the last answer."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(budget_s, left - 30) if left else budget_s)
    pause = 1.0
    while True:
        result = probe()
        if accept(result):
            return result
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what} never held; last answer {result!r}")
        time.sleep(pause)
        pause = min(pause * 2, 10.0)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """PutGatewayResponse is refused NotFound for an API id never created; on a deployed API the
    customized response is stored at once but the stage serves it only after a new deployment.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/set-up-gateway-response-using-the-api.html
    """
    ag = ctx.client("apigateway")
    absent_id = hashlib.sha256(ctx.unique_name("sim2real-gwr-").encode()).hexdigest()[:10]
    got = _refused(lambda: ag.put_gateway_response(
        restApiId=absent_id, responseType="MISSING_AUTHENTICATION_TOKEN", statusCode="401"))
    # The message names the caller's account and the unknown id; both are matched by relation.
    named = f"{ctx.account}:{absent_id}"
    assert got[1].count(named) == 1, "the NotFound message does not name the account:id pair once"
    got = (got[0], got[1].replace(named, "<account>:<api-id>"))
    assert got == ("NotFoundException", "Invalid API identifier specified <account>:<api-id>"), (
        f"PutGatewayResponse on an API id never created was refused with {got!r}"
    )

    api = ag.create_rest_api(name=ctx.unique_name("sim2real-gwr-"),
                             endpointConfiguration={"types": ["REGIONAL"]},
                             tags={"sim2real": CHECK})
    api_id = api["id"]
    ctx.on_cleanup(lambda: _drop_api(ag, api_id))
    assert _API_ID.fullmatch(api_id), f"CreateRestApi minted an id of length {len(api_id)}"
    res = ag.create_resource(restApiId=api_id, parentId=api["rootResourceId"],
                             pathPart="signed")["id"]
    assert _RESOURCE_ID.fullmatch(res), f"CreateResource minted an id of length {len(res)}"
    ag.put_method(restApiId=api_id, resourceId=res, httpMethod="GET", authorizationType="AWS_IAM")
    ag.put_integration(restApiId=api_id, resourceId=res, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=res, httpMethod="GET",
                                statusCode="200",
                                responseTemplates={"application/json": '{"signed":"yes"}'})
    stage = "responses"
    first = ag.create_deployment(restApiId=api_id, stageName=stage)["id"]
    assert _DEPLOYMENT_ID.fullmatch(first), f"CreateDeployment minted an id of length {len(first)}"

    creds = _keys(ctx)
    url = f"{ctx.api_url(api_id, stage)}/signed"
    # fixed-wait: a new API's execute-api host is published with no signal to poll, and a lookup
    # made before it exists is cached as a miss, so the first dial waits for publication.
    time.sleep(20)
    status, _, text = _wait_for(ctx, lambda: _fetch(ctx, url, creds), lambda r: r[0] == 200,
                                "the signed GET to be served")
    assert json.loads(text) == {"signed": "yes"}, f"the signed GET was served {text!r}"
    status, headers, text = _fetch(ctx, url)
    assert (status, json.loads(text)) == (403, {"message": "Missing Authentication Token"}), (
        f"an unsigned GET of the AWS_IAM method answered {status} {text!r} before customizing"
    )

    put = ag.put_gateway_response(
        restApiId=api_id, responseType="MISSING_AUTHENTICATION_TOKEN", statusCode="401",
        responseParameters={"gatewayresponse.header.x-refusal": "'unsigned'"},
        responseTemplates={"application/json": _TEMPLATE},
    )
    assert put["statusCode"] == "401", f"PutGatewayResponse answered statusCode {put['statusCode']!r}"
    stored = ag.get_gateway_response(restApiId=api_id, responseType="MISSING_AUTHENTICATION_TOKEN")
    assert (stored["statusCode"], stored["defaultResponse"],
            stored["responseParameters"], stored["responseTemplates"]) == (
        "401", False, {"gatewayresponse.header.x-refusal": "'unsigned'"},
        {"application/json": _TEMPLATE}), f"GetGatewayResponse returned {stored!r}"

    live = ag.get_stage(restApiId=api_id, stageName=stage)["deploymentId"]
    assert live == first, "the stage moved off its deployment without a new one"
    status, headers, text = _fetch(ctx, url)
    assert (status, json.loads(text), "x-refusal" in headers) == (
        403, {"message": "Missing Authentication Token"}, False), (
        f"before a redeploy the stage served {status} {text!r} with x-refusal="
        f"{headers.get('x-refusal')!r}; the deployed snapshot predates the customization"
    )

    second = ag.create_deployment(restApiId=api_id, stageName=stage)["id"]
    assert _DEPLOYMENT_ID.fullmatch(second) and second != first, (
        "the second deployment's id is not a fresh 6-character id"
    )
    status, headers, text = _wait_for(
        ctx, lambda: _fetch(ctx, url), lambda r: r[0] == 401,
        "the redeployed stage to serve the customized MISSING_AUTHENTICATION_TOKEN response")
    assert (status, json.loads(text), headers.get("x-refusal")) == (
        401, {"refusal": "MISSING_AUTHENTICATION_TOKEN"}, "unsigned"), (
        f"after the redeploy an unsigned GET answered {status} {text!r} with "
        f"x-refusal={headers.get('x-refusal')!r}, expected the customized 401"
    )
    live = ag.get_stage(restApiId=api_id, stageName=stage)["deploymentId"]
    assert live == second, "the stage does not point at the redeployment that serves the 401"
    status, _, text = _fetch(ctx, url, creds)
    assert (status, json.loads(text) if status == 200 else text) == (200, {"signed": "yes"}), (
        f"the signed GET stopped being served after the redeploy: {status} {text!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
