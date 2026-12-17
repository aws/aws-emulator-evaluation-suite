"""response-template-context-request-id-names-each-invoke."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-template-context-request-id-names-each-invoke"
GROUP = "mapping-template"
SERVICES = ["apigateway"]

STAGE = "ids"
# A request id is a lowercase UUID; an extended request id is an 11-byte base64 token.
RID_SHAPE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
XRID_SHAPE = re.compile(r"[A-Za-z0-9+/_-]{15}=")


def _with_backoff(fn):
    """Run ``fn``, sitting out control-plane TooManyRequests answers, at most 8 attempts."""
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(16.0, 2.0 * (attempt + 1)))
    raise AssertionError("unreachable")


def _api_teardown(apigw, api_id: str):
    def undo() -> None:
        try:
            _with_backoff(lambda: apigw.delete_rest_api(restApiId=api_id))
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


def _ids(resp, label: str) -> tuple[dict, str, str]:
    """The rendered body, and the request id and extended id headers of one answer, each
    held to its shape so a constant or counter id cannot stand in for a minted one."""
    rid = resp.headers.get("x-amzn-RequestId", "")
    xrid = resp.headers.get("x-amz-apigw-id", "")
    assert RID_SHAPE.fullmatch(rid), (
        f"the {label} x-amzn-RequestId is not a lowercase UUID: {len(rid)} chars, {rid!r}"
    )
    assert XRID_SHAPE.fullmatch(xrid), (
        f"the {label} x-amz-apigw-id is not a 16-char base64 token: {len(xrid)} chars, {xrid!r}"
    )
    return json.loads(resp.text), rid, xrid


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A response template's $context.requestId and $context.extendedRequestId render the ids
    that invoke's own x-amzn-RequestId and x-amz-apigw-id headers carry, fresh on every invoke.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    apigw = ctx.client("apigateway")
    api_id = _with_backoff(lambda: apigw.create_rest_api(
        name=ctx.unique_name("sim2real-rid-"),
        description="sim2real request id rendered by a response template",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_api_teardown(apigw, api_id))

    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    who = _with_backoff(lambda: apigw.create_resource(
        restApiId=api_id, parentId=root, pathPart="who"))["id"]
    _with_backoff(lambda: apigw.put_method(
        restApiId=api_id, resourceId=who, httpMethod="GET", authorizationType="NONE"))
    _with_backoff(lambda: apigw.put_integration(
        restApiId=api_id, resourceId=who, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'}))
    _with_backoff(lambda: apigw.put_method_response(
        restApiId=api_id, resourceId=who, httpMethod="GET", statusCode="200"))
    _with_backoff(lambda: apigw.put_integration_response(
        restApiId=api_id, resourceId=who, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": (
            '{"rid": "$context.requestId", "xrid": "$context.extendedRequestId"}'
        )}))
    deployment = _with_backoff(lambda: apigw.create_deployment(restApiId=api_id))["id"]
    _with_backoff(lambda: apigw.create_stage(
        restApiId=api_id, stageName=STAGE, deploymentId=deployment, tags={"sim2real": CHECK}))

    url = ctx.api_url(api_id, STAGE).rstrip("/") + "/who"
    # A new stage starts serving shortly after CreateStage returns; poll until it answers 200.
    deadline = time.monotonic() + 120
    while True:
        try:
            first = requests.get(url, verify=ctx.http_verify, timeout=30)
        except requests.ConnectionError:
            # A just-created API's host name can take a moment to resolve.
            if time.monotonic() > deadline:
                raise
            time.sleep(2)
            continue
        if first.status_code == 200 or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert first.status_code == 200, (
        f"GET /who never answered 200; last answer {first.status_code!r}: {first.text[:300]!r}"
    )
    second = requests.get(url, verify=ctx.http_verify, timeout=30)
    assert second.status_code == 200, (
        f"the second GET /who answered {second.status_code!r}: {second.text[:300]!r}"
    )

    seen = []
    for label, resp in (("first", first), ("second", second)):
        body, rid, xrid = _ids(resp, label)
        assert body == {"rid": rid, "xrid": xrid}, (
            f"expected the {label} body to render that answer's own ids "
            f"{{'rid': {rid!r}, 'xrid': {xrid!r}}}, got {body!r}"
        )
        seen.append((rid, xrid))

    assert seen[0][0] != seen[1][0] and seen[0][1] != seen[1][1], (
        f"two invokes rendered a shared id; first {seen[0]!r}, second {seen[1]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
