"""mock-request-template-response-override-holds-against-the-response-template."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mock-request-template-response-override-holds-against-the-response-template"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

STAGE_NAME = "ovr"
EARLY = (
    "#set($context.responseOverride.status = 202)\n"
    '#set($context.responseOverride.header.X-Lane = "from-request")\n'
    '{"statusCode": 200}'
)
LATE = (
    "#set($context.responseOverride.status = 207)\n"
    '#set($context.responseOverride.header.X-Lane = "from-response")\n'
    '#set($context.responseOverride.header.X-Late = "late-only")\n'
    '{"lane": "$context.responseOverride.header.X-Lane"}'
)


def _calm(call):
    """Run ``call`` and retry a TooManyRequests refusal after a doubling pause, 8 tries at most."""
    delay = 1.0
    attempt = 0
    while True:
        try:
            return call()
        except ClientError as err:
            attempt += 1
            if err.response["Error"]["Code"] != "TooManyRequestsException" or attempt >= 8:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 10.0)


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _fetch(ctx, url):
    """GET ``url``; ``(status, X-Lane, X-Late, body text)``, status None when nothing answered."""
    try:
        with urllib.request.urlopen(  # noqa: S310
            urllib.request.Request(url), timeout=20, context=_ssl_context(ctx.http_verify)
        ) as answer:
            heads = answer.headers
            return answer.status, heads.get("X-Lane"), heads.get("X-Late"), answer.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.headers.get("X-Lane"), err.headers.get("X-Late"), err.read().decode()
    except OSError:
        return None, None, None, ""


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A status and header that a MOCK request template sets in $context.responseOverride are served
    over the response template's own override of the same two, which reads the earlier value back,
    while a header only the response template overrides, and its status alone, are served.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-override-request-response-parameters.html
    """
    apigw = ctx.client("apigateway")
    api_id = _calm(lambda: apigw.create_rest_api(
        name=ctx.unique_name("sim2real-ovrboth-"),
        description="sim2real response override in both templates",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]

    def _drop_rest_api() -> None:
        try:
            _calm(lambda: apigw.delete_rest_api(restApiId=api_id))
        except ClientError as err:
            if err.response["Error"]["Code"] != "NotFoundException":
                raise

    ctx.on_cleanup(_drop_rest_api)

    roots = [r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"]
    assert len(roots) == 1, f"a new REST API should have one root resource, found {roots!r}"

    # /both overrides in the request and the response template; /late only in the response one.
    for part, request_template in (("both", EARLY), ("late", '{"statusCode": 200}')):
        rid = _calm(lambda p=part: apigw.create_resource(
            restApiId=api_id, parentId=roots[0], pathPart=p))["id"]
        _calm(lambda r=rid: apigw.put_method(
            restApiId=api_id, resourceId=r, httpMethod="GET", authorizationType="NONE"))
        _calm(lambda r=rid: apigw.put_method_response(
            restApiId=api_id, resourceId=r, httpMethod="GET", statusCode="200"))
        _calm(lambda r=rid, t=request_template: apigw.put_integration(
            restApiId=api_id, resourceId=r, httpMethod="GET", type="MOCK",
            requestTemplates={"application/json": t}))
        _calm(lambda r=rid: apigw.put_integration_response(
            restApiId=api_id, resourceId=r, httpMethod="GET", statusCode="200",
            responseTemplates={"application/json": LATE}))
    deployment = _calm(lambda: apigw.create_deployment(restApiId=api_id))["id"]
    _calm(lambda: apigw.create_stage(
        restApiId=api_id, stageName=STAGE_NAME, deploymentId=deployment,
        tags={"sim2real": CHECK}))

    base = ctx.api_url(api_id, STAGE_NAME).rstrip("/")

    # Control first: a new stage answers 403 or 404 until it serves.
    deadline = time.monotonic() + 120
    while True:
        late = _fetch(ctx, f"{base}/late")
        if late[0] == 207 or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert late[:3] == (207, "from-response", "late-only"), (
        f"the response template's overrides alone should serve 207 with X-Lane from-response and "
        f"X-Late late-only, got {late!r}"
    )
    assert json.loads(late[3]) == {"lane": "from-response"}, f"/late body was {late[3]!r}"

    both = _fetch(ctx, f"{base}/both")
    assert both[:3] == (202, "from-request", "late-only"), (
        f"the request template's status 202 and X-Lane from-request should hold over the response "
        f"template's, beside its X-Late late-only; got {both!r}"
    )
    assert json.loads(both[3]) == {"lane": "from-request"}, (
        f"the response template should read the request template's X-Lane back, got {both[3]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
