"""response-template-reads-the-request-override-the-request-template-set."""
from __future__ import annotations

import json
import secrets
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-template-reads-the-request-override-the-request-template-set"
GROUP = "mapping-template"
SERVICES = ["apigateway"]

STAGE = "carry"


def _paced(fn):
    """Call ``fn``; a control-plane TooManyRequests answer is waited out, at most 8 attempts."""
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(16.0, 2.0 * (attempt + 1)))
    raise AssertionError("unreachable")


def _remove_api(apigw, api_id: str):
    def undo() -> None:
        try:
            _paced(lambda: apigw.delete_rest_api(restApiId=api_id))
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A header or query-string override a request template sets is read back by the response
    template of the same request, and an override never set renders as an empty string.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-override-request-response-parameters.html
    """
    apigw = ctx.client("apigateway")
    api_id = _paced(lambda: apigw.create_rest_api(
        name=ctx.unique_name("sim2real-reqovr-"),
        description="sim2real request override read back in a response template",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_remove_api(apigw, api_id))

    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    carry = _paced(lambda: apigw.create_resource(
        restApiId=api_id, parentId=root, pathPart="carry"))["id"]
    _paced(lambda: apigw.put_method(
        restApiId=api_id, resourceId=carry, httpMethod="GET", authorizationType="NONE",
        requestParameters={"method.request.querystring.seed": False}))
    _paced(lambda: apigw.put_integration(
        restApiId=api_id, resourceId=carry, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": (
            "#set($context.requestOverride.header.XCarry = \"v-$input.params('seed')\")\n"
            "#set($context.requestOverride.querystring.q = \"q-$input.params('seed')\")\n"
            '{"statusCode": 200}'
        )}))
    _paced(lambda: apigw.put_method_response(
        restApiId=api_id, resourceId=carry, httpMethod="GET", statusCode="200"))
    _paced(lambda: apigw.put_integration_response(
        restApiId=api_id, resourceId=carry, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": (
            '{"carried": "$context.requestOverride.header.XCarry",'
            ' "query": "$context.requestOverride.querystring.q",'
            ' "unset": "$context.requestOverride.header.XNever"}'
        )}))
    deployment = _paced(lambda: apigw.create_deployment(restApiId=api_id))["id"]
    _paced(lambda: apigw.create_stage(
        restApiId=api_id, stageName=STAGE, deploymentId=deployment, tags={"sim2real": CHECK}))

    url = ctx.api_url(api_id, STAGE).rstrip("/") + "/carry"
    first, second = secrets.token_hex(6), secrets.token_hex(6)

    # A new stage starts serving shortly after CreateStage returns; poll until it answers 200.
    deadline = time.monotonic() + 120
    while True:
        try:
            resp = requests.get(url, params={"seed": first}, verify=ctx.http_verify, timeout=30)
        except requests.ConnectionError:
            # The new API's host name may not resolve yet; that is the stage not serving yet.
            if time.monotonic() > deadline:
                raise
            time.sleep(2)
            continue
        if resp.status_code == 200 or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert resp.status_code == 200, (
        f"GET /carry never answered 200; last answer {resp.status_code!r}: {resp.text[:300]!r}"
    )
    body = json.loads(resp.text)
    assert body == {"carried": f"v-{first}", "query": f"q-{first}", "unset": ""}, (
        f"expected the response template to read the header and query overrides set for seed "
        f"{first!r} and an empty unset override, got {body!r}"
    )

    again = requests.get(url, params={"seed": second}, verify=ctx.http_verify, timeout=30)
    assert again.status_code == 200, (
        f"the second GET /carry answered {again.status_code!r}: {again.text[:300]!r}"
    )
    body2 = json.loads(again.text)
    assert body2 == {"carried": f"v-{second}", "query": f"q-{second}", "unset": ""}, (
        f"expected the overrides of the second request (seed {second!r}), not the first's, "
        f"got {body2!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
