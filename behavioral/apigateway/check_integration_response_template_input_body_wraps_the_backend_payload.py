"""integration-response-template-input-body-wraps-the-backend-payload."""
from __future__ import annotations

import json
import secrets
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "integration-response-template-input-body-wraps-the-backend-payload"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_WRAPPER = '{"wrapped":$input.body,"raw":"$util.escapeJavaScript($input.body)","via":"front"}'


def _teardown(undo, *gone_codes):
    """A cleanup that treats only ``gone_codes`` as already deleted and raises anything else."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


def _drop_api(apigw, api_id):
    """DeleteRestApi is rate limited per account, so a refusal for rate is retried with backoff."""
    pause = 2.0
    for _ in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException":
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError(f"rest api still present after 8 delete attempts (id length {len(api_id)})")


def _get_json(ctx, url, want_key, *, budget_s=180.0):
    """GET until a 200 whose JSON body carries ``want_key``; a new deployment routes asynchronously."""
    deadline = time.monotonic() + budget_s
    while True:
        reply = requests.get(url, headers={"Accept": "application/json"}, timeout=30,
                             verify=ctx.http_verify)
        if reply.status_code == 200:
            try:
                doc = json.loads(reply.text)
            except ValueError:
                doc = None
            if isinstance(doc, dict) and want_key in doc:
                return reply.text, doc
        if time.monotonic() > deadline:
            raise AssertionError(
                f"GET {url} never returned JSON with {want_key!r}; last {reply.status_code}: "
                f"{reply.text[:300]!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$input.body in an HTTP integration's response template is the backend's body verbatim:
    it embeds as JSON and, escaped, equals the exact bytes the backend method returns on its own.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-inbody-"), description="sim2real input body template",
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _drop_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    stage = "relay"
    base = ctx.api_url(api_id, stage)

    ref = secrets.token_hex(8)
    backend_body = f'{{"order":{{"ref":"{ref}","lines":[1,2,3],"paid":true}}}}'
    origin = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="origin")["id"]
    apigw.put_method(restApiId=api_id, resourceId=origin, httpMethod="GET", authorizationType="NONE")
    apigw.put_integration(
        restApiId=api_id, resourceId=origin, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    apigw.put_method_response(restApiId=api_id, resourceId=origin, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(
        restApiId=api_id, resourceId=origin, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": backend_body},
    )

    front = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="front")["id"]
    apigw.put_method(restApiId=api_id, resourceId=front, httpMethod="GET", authorizationType="NONE")
    apigw.put_integration(
        restApiId=api_id, resourceId=front, httpMethod="GET", type="HTTP",
        integrationHttpMethod="GET", uri=f"{base}/origin",
    )
    apigw.put_method_response(restApiId=api_id, resourceId=front, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(
        restApiId=api_id, resourceId=front, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": _WRAPPER},
    )
    apigw.create_deployment(restApiId=api_id, stageName=stage)
    ctx.on_cleanup(_teardown(
        lambda: apigw.delete_stage(restApiId=api_id, stageName=stage), "NotFoundException"))

    direct_text, direct = _get_json(ctx, f"{base}/origin", "order")
    assert direct_text == backend_body, (
        f"the backend method returned {direct_text!r}, expected its template {backend_body!r}"
    )

    _, relayed = _get_json(ctx, f"{base}/front", "wrapped")
    assert relayed["via"] == "front", f"the front template rendered via={relayed['via']!r}"
    assert relayed["wrapped"] == direct, (
        f"$input.body embedded as {relayed['wrapped']!r}, expected the backend object {direct!r}"
    )
    assert relayed["raw"] == backend_body, (
        f"escaped $input.body rendered {relayed['raw']!r}, expected the backend bytes {backend_body!r}"
    )
    assert relayed["wrapped"]["order"]["ref"] == ref, (
        f"the relayed order ref is {relayed['wrapped']['order']['ref']!r}, expected {ref!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
