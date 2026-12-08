"""exact-content-type-model-overrides-default-model."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "exact-content-type-model-overrides-default-model"
GROUP = "request-validation"
SERVICES = ["apigateway"]

_STAGE = "edge"
_DRAFT4 = "http://json-schema.org/draft-04/schema#"
_NEEDS_UNIT = {"$schema": _DRAFT4, "type": "object", "required": ["unit"],
               "properties": {"unit": {"type": "string"}}}
_NEEDS_COUNT = {"$schema": _DRAFT4, "type": "object", "required": ["count"],
                "properties": {"count": {"type": "integer"}}}
_UNIT_ONLY = json.dumps({"unit": "kg"})
_COUNT_ONLY = json.dumps({"count": 4})
_OK = (200, '{"accepted": 1}')
_REFUSED = (400, '{"message": "Invalid request body"}')


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_api(ag, api_id: str) -> None:
    """DeleteRestApi has a low per-account rate; back off on its throttle, at most 8 tries."""
    for attempt in range(8):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(20.0, 2.0 * 2 ** attempt))


def _put(ctx, url: str, ctype: str, body: str) -> tuple[int, str]:
    r = requests.put(url, data=body.encode(), headers={"Content-Type": ctype}, timeout=20,
                     verify=ctx.http_verify)
    return r.status_code, r.text


@tags("axis:happy-path", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """When requestModels holds both an exact Content-Type key and `$default`, a request of that
    type is validated only by its exact model, and every other type falls to the `$default` model.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-method-settings-method-request.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-modelpick-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda a=api_id: _drop_api(ag, a), "NotFoundException"))

    root = next(r["id"] for p in ag.get_paginator("get_resources").paginate(restApiId=api_id)
                for r in p["items"] if r["path"] == "/")
    for name, schema in (("NeedsUnit", _NEEDS_UNIT), ("NeedsCount", _NEEDS_COUNT)):
        ag.create_model(restApiId=api_id, name=name, contentType="application/json",
                        schema=json.dumps(schema))
    validator = ag.create_request_validator(restApiId=api_id, name="bodies",
                                            validateRequestBody=True)["id"]
    rid = ag.create_resource(restApiId=api_id, parentId=root, pathPart="stock")["id"]
    models = {"application/json": "NeedsUnit", "$default": "NeedsCount"}
    ag.put_method(restApiId=api_id, resourceId=rid, httpMethod="PUT", authorizationType="NONE",
                  requestValidatorId=validator, requestModels=models)
    ag.put_integration(restApiId=api_id, resourceId=rid, httpMethod="PUT", type="MOCK",
                       requestTemplates={t: '{"statusCode": 200}'
                                         for t in ("application/json", "text/plain")})
    ag.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="PUT", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=rid, httpMethod="PUT",
                                statusCode="200",
                                responseTemplates={"application/json": '{"accepted": 1}'})
    read = ag.get_method(restApiId=api_id, resourceId=rid, httpMethod="PUT").get("requestModels")
    assert read == models, f"GetMethod requestModels reads {read!r}, expected {models!r}"

    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.api_url(api_id, _STAGE)}/stock"
    left = ctx.time_left()
    deadline = time.monotonic() + (min(90.0, left - 30) if left else 90.0)
    while True:
        try:
            first = _put(ctx, url, "application/json", _UNIT_ONLY)
        except requests.exceptions.ConnectionError as exc:
            # a new stage's host can take a moment to resolve
            first = (None, type(exc).__name__)
        if first == _OK:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the stage never accepted a body its JSON model allows: {first!r}")
        time.sleep(2)

    cases = [
        ("application/json", _COUNT_ONLY, _REFUSED),
        ("text/plain", _COUNT_ONLY, _OK),
        ("text/plain", _UNIT_ONLY, _REFUSED),
    ]
    for ctype, body, want in cases:
        got = _put(ctx, url, ctype, body)
        assert got == want, f"{ctype} body {body} answered {got!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
