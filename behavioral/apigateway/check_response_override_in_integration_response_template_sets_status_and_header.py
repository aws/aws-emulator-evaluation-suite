"""response-override-in-integration-response-template-sets-status-and-header."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-override-in-integration-response-template-sets-status-and-header"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_OVERRIDING = """#set($pot = $input.params('pot'))
#if($pot == 'tea')
#set($context.responseOverride.status = 418)
#set($context.responseOverride.header.X-Brew = "kettle-$context.stage")
#end
{"pot":"$pot"}"""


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


def _brew(ctx, url, pot, *, budget_s=180.0):
    """GET ?pot=<pot> until the stage routes it (a body naming the pot); returns the response."""
    deadline = time.monotonic() + budget_s
    while True:
        reply = requests.get(url, params={"pot": pot}, headers={"Accept": "application/json"},
                             timeout=20, verify=ctx.http_verify)
        try:
            routed = json.loads(reply.text).get("pot") == pot
        except (ValueError, AttributeError):
            routed = False
        if routed:
            return reply
        if time.monotonic() > deadline:
            raise AssertionError(
                f"GET {url}?pot={pot} never rendered the template; last {reply.status_code}: "
                f"{reply.text[:300]!r}"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Setting $context.responseOverride.status and .header in an integration response template
    replaces the mapped 200 and adds the header; a request that skips the #set keeps 200, no header.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/apigateway-override-request-response-parameters.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-override-"), description="sim2real response override",
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _drop_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    rid = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="brew")["id"]
    apigw.put_method(restApiId=api_id, resourceId=rid, httpMethod="GET", authorizationType="NONE")
    apigw.put_integration(
        restApiId=api_id, resourceId=rid, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    apigw.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(
        restApiId=api_id, resourceId=rid, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": _OVERRIDING},
    )
    stage = "kitchen"
    apigw.create_deployment(restApiId=api_id, stageName=stage)
    ctx.on_cleanup(_teardown(
        lambda: apigw.delete_stage(restApiId=api_id, stageName=stage), "NotFoundException"))
    url = f"{ctx.api_url(api_id, stage)}/brew"

    plain = _brew(ctx, url, "coffee")
    assert plain.status_code == 200, (
        f"without the override branch the mapped status is 200, got {plain.status_code}"
    )
    assert "X-Brew" not in plain.headers, (
        f"the override header appeared without its #set: {plain.headers.get('X-Brew')!r}"
    )

    tea = _brew(ctx, url, "tea")
    assert tea.status_code == 418, (
        f"$context.responseOverride.status = 418 returned {tea.status_code}: {tea.text[:200]!r}"
    )
    assert tea.headers.get("X-Brew") == f"kettle-{stage}", (
        f"$context.responseOverride.header.X-Brew was {tea.headers.get('X-Brew')!r}, "
        f"expected {'kettle-' + stage!r}"
    )
    assert json.loads(tea.text) == {"pot": "tea"}, (
        f"the overridden response kept the template body; got {tea.text!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
