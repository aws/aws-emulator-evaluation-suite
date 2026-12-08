"""default-request-model-validates-every-content-type-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "default-request-model-validates-every-content-type-rejected"
GROUP = "request-validation"
SERVICES = ["apigateway"]

_STAGE = "v1"
_INVALID_BODY = '{"message": "Invalid request body"}'
_SCHEMA = {
    "$schema": "http://json-schema.org/draft-04/schema#",
    "type": "object",
    "required": ["qty"],
    "properties": {"qty": {"type": "integer"}},
}
_GOOD = json.dumps({"qty": 3})
_BAD = json.dumps({"qty": "three"})
_TYPES = ("application/json", "text/plain", "application/xml")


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


def _post_method(ag, api_id: str, parent: str, part: str, models: dict, validator: str) -> str:
    """POST /<part> with ``models`` as its requestModels and a MOCK integration answering 200."""
    rid = ag.create_resource(restApiId=api_id, parentId=parent, pathPart=part)["id"]
    ag.put_method(restApiId=api_id, resourceId=rid, httpMethod="POST", authorizationType="NONE",
                  requestValidatorId=validator, requestModels=models)
    ag.put_integration(restApiId=api_id, resourceId=rid, httpMethod="POST", type="MOCK",
                       requestTemplates={t: '{"statusCode": 200}' for t in _TYPES})
    ag.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="POST", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=rid, httpMethod="POST",
                                statusCode="200", responseTemplates={"application/json": '{"ok": true}'})
    return rid


def _send(ctx, url: str, ctype: str, body: str) -> tuple[int, str]:
    r = requests.post(url, data=body.encode(), headers={"Content-Type": ctype},
                      timeout=20, verify=ctx.http_verify)
    return r.status_code, r.text


def _until_served(ctx, url: str, budget_s: float = 90.0) -> None:
    """A new stage takes a moment to serve; poll the valid JSON request until it answers 200."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(budget_s, left - 30) if left else budget_s)
    while True:
        try:
            got = _send(ctx, url, "application/json", _GOOD)
        except requests.exceptions.ConnectionError as exc:
            # a new stage's host can take a moment to resolve
            got = (None, type(exc).__name__)
        if got[0] == 200:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the stage never served the valid request; last answer {got!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """A model keyed `$default` in requestModels validates a body of any Content-Type, refusing an
    invalid text/plain body 400; the same model keyed application/json validates JSON only.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-method-settings-method-request.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-defmodel-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda a=api_id: _drop_api(ag, a), "NotFoundException"))

    root = next(r["id"] for p in ag.get_paginator("get_resources").paginate(restApiId=api_id)
                for r in p["items"] if r["path"] == "/")
    ag.create_model(restApiId=api_id, name="Quantity", contentType="application/json",
                    schema=json.dumps(_SCHEMA))
    validator = ag.create_request_validator(restApiId=api_id, name="body-only",
                                            validateRequestBody=True,
                                            validateRequestParameters=False)["id"]
    any_id = _post_method(ag, api_id, root, "anytype", {"$default": "Quantity"}, validator)
    _post_method(ag, api_id, root, "jsononly", {"application/json": "Quantity"}, validator)

    method = ag.get_method(restApiId=api_id, resourceId=any_id, httpMethod="POST")
    assert method.get("requestModels") == {"$default": "Quantity"}, (
        f"GetMethod requestModels reads {method.get('requestModels')!r}")

    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = ctx.api_url(api_id, _STAGE)
    any_url, json_url = f"{base}/anytype", f"{base}/jsononly"
    _until_served(ctx, any_url)

    got = _send(ctx, any_url, "text/plain", _GOOD)
    assert got == (200, '{"ok": true}'), f"a valid text/plain body under $default answered {got!r}"

    for ctype in _TYPES:
        got = _send(ctx, any_url, ctype, _BAD)
        assert got == (400, _INVALID_BODY), (
            f"an invalid {ctype} body under $default answered {got!r}, expected 400 {_INVALID_BODY}")

    got = _send(ctx, json_url, "application/json", _BAD)
    assert got == (400, _INVALID_BODY), f"the JSON-keyed model let an invalid JSON body by: {got!r}"
    got = _send(ctx, json_url, "text/plain", _BAD)
    assert got == (200, '{"ok": true}'), (
        f"the JSON-keyed model validated a text/plain body it is not keyed to: {got!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
