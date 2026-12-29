"""response-template-context-is-canary-request-marks-requests-the-canary-serves."""
from __future__ import annotations

import http.client
import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-template-context-is-canary-request-marks-requests-the-canary-serves"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_RENDER = '{"canary": "$context.isCanaryRequest", "deployment": "$context.deploymentId"}'

_ID = re.compile(r"[a-z0-9]{6,10}")


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _gone_ok(undo, *gone: str):
    """A teardown step that treats only the listed not-found codes as already deleted."""

    def step() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return step


def _drop_api(apigw, api_id: str) -> None:
    """DeleteRestApi is paced per account; wait out a 429 a bounded number of times."""
    pause = 2.0
    for attempt in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)


def _signed_get(ctx, url: str):
    """(status, text) of one SigV4-signed GET; status None when no answer came back."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    signed = AWSRequest(method="GET", url=url)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(signed)
    req = urllib.request.Request(url, headers=dict(signed.headers.items()), method="GET")
    try:
        with urllib.request.urlopen(req, context=_ssl_context(ctx.http_verify), timeout=30) as r:
            return r.status, r.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode()
    except (OSError, http.client.HTTPException):
        return None, ""


def _render_until(ctx, url: str, done):
    """GET until ``done(body)`` holds on a 200; raise with the last answer at the deadline."""
    left = ctx.time_left()
    deadline = time.monotonic() + (90.0 if left is None else max(5.0, min(90.0, left - 60)))
    status, text = None, ""
    while True:
        status, text = _signed_get(ctx, url)
        if status == 200 and done(json.loads(text)):
            return json.loads(text)
        if time.monotonic() > deadline:
            raise AssertionError(f"the stage never rendered the expected body: {status!r} {text[:300]!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$context.isCanaryRequest renders true on a request the stage's canary serves, false on one
    its base deployment serves while a canary is set, and nothing on a stage without a canary.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-ctxcanary-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(apigw, a))

    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="which")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="GET", authorizationType="AWS_IAM")
    apigw.put_integration(restApiId=api_id, resourceId=res, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=res, httpMethod="GET",
                                   statusCode="200", selectionPattern="",
                                   responseTemplates={"application/json": _RENDER})
    base = apigw.create_deployment(restApiId=api_id, stageName="live")["id"]
    ctx.on_cleanup(_gone_ok(lambda: apigw.delete_stage(restApiId=api_id, stageName="live"),
                            "NotFoundException"))
    assert _ID.fullmatch(base), f"the base deployment id has {len(base)} characters"
    canary = apigw.create_deployment(restApiId=api_id, stageName="live",
                                     canarySettings={"percentTraffic": 100.0})["id"]
    assert _ID.fullmatch(canary) and canary != base, (
        f"the canary deployment id has {len(canary)} characters, equal to the base: {canary == base!r}"
    )
    stage = apigw.get_stage(restApiId=api_id, stageName="live")
    assert (stage["deploymentId"], stage["canarySettings"]["deploymentId"]) == (base, canary), (
        f"after a canary deployment the stage keeps its base: {stage['deploymentId'] == base!r}; "
        f"the canary is the new deployment: {stage['canarySettings'].get('deploymentId') == canary!r}"
    )

    live = ctx.api_url(api_id, "live") + "/which"
    to_canary = _render_until(ctx, live, lambda b: b.get("deployment") == canary)
    assert to_canary["canary"] == "true", (
        f"a request the canary deployment served rendered isCanaryRequest {to_canary['canary']!r}"
    )

    apigw.update_stage(restApiId=api_id, stageName="live", patchOperations=[
        {"op": "replace", "path": "/canarySettings/percentTraffic", "value": "0.0"}])
    to_base = _render_until(ctx, live, lambda b: b.get("deployment") == base)
    assert to_base["canary"] == "false", (
        f"with the canary at 0% the base deployment's request rendered isCanaryRequest "
        f"{to_base['canary']!r}"
    )

    apigw.create_stage(restApiId=api_id, stageName="plain", deploymentId=base)
    ctx.on_cleanup(_gone_ok(lambda: apigw.delete_stage(restApiId=api_id, stageName="plain"),
                            "NotFoundException"))
    plain = _render_until(ctx, ctx.api_url(api_id, "plain") + "/which",
                          lambda b: b.get("deployment") == base)
    assert plain["canary"] == "", (
        f"a stage with no canary rendered isCanaryRequest {plain['canary']!r}, not an empty value"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
