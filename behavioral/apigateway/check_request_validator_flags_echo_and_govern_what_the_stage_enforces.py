"""request-validator-flags-echo-and-govern-what-the-stage-enforces."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-validator-flags-echo-and-govern-what-the-stage-enforces"
GROUP = "request-validation"
SERVICES = ["apigateway"]

_STAGE = "live"
_FLAGS = {
    "body-only": (True, False),
    "params-only": (False, True),
    "both": (True, True),
    "neither": (False, False),
}
_SCHEMA = {
    "$schema": "http://json-schema.org/draft-04/schema#",
    "type": "object",
    "required": ["sku"],
    "properties": {"sku": {"type": "string", "minLength": 2}},
}
_GOOD = json.dumps({"sku": "ab-7"})
_BAD = json.dumps({"sku": 7})
_OK = (200, '{"served": true}')
_BODY_REFUSED = (400, '{"message": "Invalid request body"}')
_PARAM_REFUSED = (400, '{"message": "Missing required request parameters: [lot]"}')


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


def _listed_validators(ag, api_id: str) -> dict:
    out, position = {}, None
    while True:
        page = ag.get_request_validators(restApiId=api_id, limit=2,
                                         **({"position": position} if position else {}))
        for v in page.get("items", []):
            out[v["id"]] = v
        position = page.get("position")
        if not position:
            return out


def _guarded_post(ag, api_id: str, root: str, part: str, validator: str) -> None:
    """POST /<part> needing query string `lot` and a JSON body matching Sku, behind ``validator``."""
    rid = ag.create_resource(restApiId=api_id, parentId=root, pathPart=part)["id"]
    ag.put_method(restApiId=api_id, resourceId=rid, httpMethod="POST", authorizationType="NONE",
                  requestValidatorId=validator,
                  requestParameters={"method.request.querystring.lot": True},
                  requestModels={"application/json": "Sku"})
    ag.put_integration(restApiId=api_id, resourceId=rid, httpMethod="POST", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="POST", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=rid, httpMethod="POST",
                                statusCode="200",
                                responseTemplates={"application/json": '{"served": true}'})


def _post(ctx, url: str, body: str, lot: bool) -> tuple[int, str]:
    r = requests.post(url, data=body.encode(), params={"lot": "L1"} if lot else None,
                      headers={"Content-Type": "application/json"}, timeout=20,
                      verify=ctx.http_verify)
    return r.status_code, r.text


def _until_served(ctx, url: str, budget_s: float = 90.0) -> None:
    """A new stage takes a moment to serve; poll a fully valid request until it answers 200."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(budget_s, left - 30) if left else budget_s)
    while True:
        try:
            got = _post(ctx, url, _GOOD, True)
        except requests.exceptions.ConnectionError as exc:
            # a new stage's host can take a moment to resolve
            got = (None, type(exc).__name__)
        if got == _OK:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"the stage never served a valid request; last answer {got!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes",
      "concern:data-plane", "plane:control", "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """CreateRequestValidator returns the validateRequestBody and validateRequestParameters it was
    given, GetRequestValidators reads them back, and on the stage each flag gates only its check.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-method-request-validation.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-rvflags-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": CHECK})["id"]
    ctx.on_cleanup(_teardown(lambda a=api_id: _drop_api(ag, a), "NotFoundException"))

    made = {}
    for name, (body, params) in _FLAGS.items():
        resp = ag.create_request_validator(restApiId=api_id, name=name, validateRequestBody=body,
                                           validateRequestParameters=params)
        echoed = (resp.get("name"), resp.get("validateRequestBody"),
                  resp.get("validateRequestParameters"))
        assert echoed == (name, body, params), (
            f"CreateRequestValidator {name} answered {echoed!r}, expected {(name, body, params)!r}")
        made[name] = resp["id"]
    assert len(set(made.values())) == 4, f"four validators got ids {sorted(made.values())!r}"

    listed = _listed_validators(ag, api_id)
    assert set(listed) == set(made.values()), (
        f"GetRequestValidators lists {len(listed)} ids, not the four created")
    for name, vid in made.items():
        v = listed[vid]
        got = (v.get("name"), v.get("validateRequestBody"), v.get("validateRequestParameters"))
        assert got == (name, *_FLAGS[name]), f"validator {name} lists as {got!r}"

    root = next(r["id"] for p in ag.get_paginator("get_resources").paginate(restApiId=api_id)
                for r in p["items"] if r["path"] == "/")
    ag.create_model(restApiId=api_id, name="Sku", contentType="application/json",
                    schema=json.dumps(_SCHEMA))
    for name in _FLAGS:
        _guarded_post(ag, api_id, root, name, made[name])
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = ctx.api_url(api_id, _STAGE)
    urls = {name: f"{base}/{name}" for name in _FLAGS}
    for url in urls.values():
        _until_served(ctx, url)

    expect = {
        ("body-only", _BAD, False): _BODY_REFUSED,
        ("body-only", _GOOD, False): _OK,
        ("params-only", _BAD, False): _PARAM_REFUSED,
        ("params-only", _BAD, True): _OK,
        ("neither", _BAD, False): _OK,
        ("both", _BAD, True): _BODY_REFUSED,
        ("both", _GOOD, False): _PARAM_REFUSED,
    }
    for (name, body, lot), want in expect.items():
        got = _post(ctx, urls[name], body, lot)
        shape = "invalid" if body == _BAD else "valid"
        assert got == want, (
            f"{name}: a {shape} body {'with' if lot else 'without'} lot answered {got!r}, "
            f"expected {want!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
