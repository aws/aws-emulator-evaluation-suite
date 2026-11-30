"""apigw-never-passthrough-rejects-unmapped-content-type-until-a-template-is-added."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apigw-never-passthrough-rejects-unmapped-content-type-until-a-template-is-added"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_JSON_TEMPLATE = '{"statusCode": $input.json(\'$.want\')}'
_TEXT_TEMPLATE = '{"statusCode": 202}'
_JSON_BODY = b'{"want": 201}'
_TEXT_BODY = b"want=201"


def _remove(delete, *gone: str):
    """Teardown that swallows only the resource's not-found code."""

    def go() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return go


def _retry_throttled(call, *, attempts: int = 8):
    """call(), retried with growing pauses while API Gateway throttles the control plane."""
    for n in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or n == attempts - 1:
                raise
            time.sleep(min(8.0, 2.0**n))


def _call(ctx, url: str, body: bytes, content_type: str):
    """(status, JSON body or text) of a POST with the given Content-Type."""
    answer = requests.post(url, data=body, headers={"Content-Type": content_type},
                           timeout=20, verify=ctx.http_verify)
    try:
        return answer.status_code, answer.json()
    except ValueError:
        return answer.status_code, answer.text


def _until(ctx, url: str, body: bytes, content_type: str, status: int, *, budget_s: float = 150.0):
    """POST until the stage answers `status` (a deployment taking effect), raising at the deadline."""
    left = ctx.time_left()
    budget = budget_s if left is None else min(budget_s, max(10.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        try:
            got = _call(ctx, url, body, content_type)
        except requests.ConnectionError as exc:
            # A new API's host can take a while to resolve; the deadline below still bounds it.
            got = (None, repr(exc))
        if got[0] == status:
            return got
        if time.monotonic() >= deadline:
            raise AssertionError(f"POST {url} as {content_type} never answered {status}; last {got!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """With passthroughBehavior NEVER, a request whose Content-Type has no request template is
    refused 415 while the mapped type is transformed; adding a template for that type serves it.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_PutIntegration.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integration-passthrough-behaviors.html
    """
    ag = ctx.client("apigateway")

    api_id = _retry_throttled(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-apigw-never-"),
        description="sim2real NEVER passthrough content type",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_remove(lambda: _retry_throttled(lambda: ag.delete_rest_api(restApiId=api_id)),
                           "NotFoundException"))

    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res_id = _retry_throttled(lambda: ag.create_resource(
        restApiId=api_id, parentId=root, pathPart="order"))["id"]
    ctx.on_cleanup(_remove(lambda: _retry_throttled(
        lambda: ag.delete_resource(restApiId=api_id, resourceId=res_id)), "NotFoundException"))
    _retry_throttled(lambda: ag.put_method(
        restApiId=api_id, resourceId=res_id, httpMethod="POST", authorizationType="NONE"))
    _retry_throttled(lambda: ag.put_integration(
        restApiId=api_id, resourceId=res_id, httpMethod="POST", type="MOCK",
        passthroughBehavior="NEVER", requestTemplates={"application/json": _JSON_TEMPLATE}))
    for status, pattern in (("200", None), ("201", "201"), ("202", "202")):
        _retry_throttled(lambda s=status: ag.put_method_response(
            restApiId=api_id, resourceId=res_id, httpMethod="POST", statusCode=s))
        extra = {} if pattern is None else {"selectionPattern": pattern}
        _retry_throttled(lambda s=status, e=extra: ag.put_integration_response(
            restApiId=api_id, resourceId=res_id, httpMethod="POST", statusCode=s,
            responseTemplates={"application/json": f'{{"status": "{s}"}}'}, **e))

    stage = "never"
    _retry_throttled(lambda: ag.create_deployment(restApiId=api_id, stageName=stage))
    ctx.on_cleanup(_remove(lambda: _retry_throttled(
        lambda: ag.delete_stage(restApiId=api_id, stageName=stage)), "NotFoundException"))
    url = f"{ctx.api_url(api_id, stage)}/order"

    control = _until(ctx, url, _JSON_BODY, "application/json", 201)
    assert control == (201, {"status": "201"}), (
        f"the mapped application/json body must run its template and select 201; got {control!r}"
    )

    refused = _call(ctx, url, _TEXT_BODY, "text/plain")
    assert refused == (415, {"message": "Unsupported Media Type"}), (
        f"an unmapped text/plain body under NEVER must be refused "
        f"(415, {{'message': 'Unsupported Media Type'}}); got {refused!r}"
    )

    integration = ag.get_integration(restApiId=api_id, resourceId=res_id, httpMethod="POST")
    stored = sorted(integration["requestTemplates"])
    assert stored == ["application/json"], (
        f"the refusal must leave the integration's templates as configured; they are {stored!r}"
    )

    _retry_throttled(lambda: ag.update_integration(
        restApiId=api_id, resourceId=res_id, httpMethod="POST",
        patchOperations=[{"op": "add", "path": "/requestTemplates/text~1plain",
                          "value": _TEXT_TEMPLATE}]))
    second = _retry_throttled(lambda: ag.create_deployment(restApiId=api_id, stageName=stage))["id"]
    # The stage points at this deployment, so it goes first.
    ctx.on_cleanup(_remove(lambda: _retry_throttled(
        lambda: ag.delete_deployment(restApiId=api_id, deploymentId=second)), "NotFoundException"))
    ctx.on_cleanup(_remove(lambda: _retry_throttled(
        lambda: ag.delete_stage(restApiId=api_id, stageName=stage)), "NotFoundException"))

    restored = _until(ctx, url, _TEXT_BODY, "text/plain", 202)
    assert restored == (202, {"status": "202"}), (
        f"once text/plain has its own template the identical request must be served by it; "
        f"got {restored!r}"
    )
    again = _call(ctx, url, _JSON_BODY, "application/json")
    assert again == (201, {"status": "201"}), (
        f"adding the text/plain template must leave the application/json path unchanged; "
        f"got {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
