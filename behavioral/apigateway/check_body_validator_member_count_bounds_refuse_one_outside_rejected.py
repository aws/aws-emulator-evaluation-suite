"""body-validator-member-count-bounds-refuse-one-outside-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "body-validator-member-count-bounds-refuse-one-outside-rejected"
GROUP = "request-validation"
SERVICES = ["apigateway"]

_STAGE = "live"
_PATH = "labels"
_JSON = "application/json"
_SCHEMA = {
    "$schema": "http://json-schema.org/draft-04/schema#",
    "title": "LabelSet",
    "type": "object",
    "minProperties": 2,
    "maxProperties": 3,
    "additionalProperties": {"type": "string"},
}
_AT_MIN = {"env": "prod", "team": "core"}
_AT_MAX = {"env": "prod", "team": "core", "tier": "gold"}
_ACCEPTED = _AT_MIN
_TOO_MANY = {"env": "prod", "team": "core", "tier": "gold", "zone": "west"}
_REFUSED = _TOO_MANY
_TOO_FEW = {"env": "prod"}
_REASON = "object has too many properties (found 4 but schema requires at most 3)"
_FEW_REASON = "object has too few properties (found 1 but schema requires at least 2)"
_SERVED = {"accepted": True}
# The refusal body names the validator's reason, so each schema keyword is told apart at the stage.
_REFUSAL_TEMPLATE = '{"reason": "$context.error.validationErrorString"}'
_LOG_REASON = "Request body does not match model schema for content type application/json: "
_LOG_PASSED = "Request validation succeeded for content type application/json"


def _tls(verify) -> ssl.SSLContext:
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _post(url: str, doc, verify) -> tuple[int, dict, str]:
    """POST ``doc`` as JSON; the status, the lower-cased response headers and the body text."""
    req = urllib.request.Request(
        url, data=json.dumps(doc).encode(), method="POST", headers={"Content-Type": _JSON}
    )
    try:
        with urllib.request.urlopen(req, context=_tls(verify), timeout=30) as resp:  # noqa: S310
            headers = {k.lower(): v for k, v in resp.headers.items()}
            return resp.status, headers, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read().decode()


def _until_served(ctx, url: str, doc) -> tuple[int, dict, str]:
    """Send the legal body until the fresh stage answers 200; a new deployment takes a moment."""
    left = ctx.time_left()
    cap = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        answer = _post(url, doc, ctx.http_verify)
        if answer[0] == 200 or time.monotonic() > deadline:
            return answer
        time.sleep(2)


def _remove_api(apigw, api_id: str) -> None:
    """Delete the REST API; DeleteRestApi is rate limited per account, so back off on 429."""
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
        time.sleep(min(4 * 2**attempt, 32))


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A body validator holds an object to its model's minProperties and maxProperties: two and
    three members are served, four and one are answered 400 with the bound each one broke.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/models-mappings-models.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-method-request-validation.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-propcount-"),
        description="sim2real request body validation",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda a=api_id: _remove_api(apigw, a))

    apigw.create_model(
        restApiId=api_id, name="LabelSet", contentType=_JSON, schema=json.dumps(_SCHEMA)
    )
    validator_id = apigw.create_request_validator(
        restApiId=api_id, name="body-only", validateRequestBody=True,
        validateRequestParameters=False,
    )["id"]
    root_id = next(
        r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"
    )
    leaf_id = apigw.create_resource(restApiId=api_id, parentId=root_id, pathPart=_PATH)["id"]
    method = {"restApiId": api_id, "resourceId": leaf_id, "httpMethod": "POST"}
    apigw.put_method(
        **method, authorizationType="NONE", requestValidatorId=validator_id,
        requestModels={_JSON: "LabelSet"},
    )
    apigw.put_integration(**method, type="MOCK", requestTemplates={_JSON: '{"statusCode": 200}'})
    apigw.put_method_response(**method, statusCode="200")
    apigw.put_integration_response(
        **method, statusCode="200", responseTemplates={_JSON: json.dumps(_SERVED)}
    )
    apigw.put_gateway_response(
        restApiId=api_id, responseType="BAD_REQUEST_BODY",
        responseTemplates={_JSON: _REFUSAL_TEMPLATE},
    )
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.api_url(api_id, _STAGE)}/{_PATH}"


    status, _, text = _until_served(ctx, url, _AT_MIN)
    assert (status, json.loads(text or "null")) == (200, _SERVED), (
        f"two members (the minimum) was answered {status} {text!r}, expected 200 with {_SERVED!r}"
    )

    status, _, text = _post(url, _AT_MAX, ctx.http_verify)
    assert (status, json.loads(text or "null")) == (200, _SERVED), (
        f"three members (the maximum) was answered {status} {text!r}, expected 200 with {_SERVED!r}"
    )

    status, headers, text = _post(url, _TOO_MANY, ctx.http_verify)
    assert status == 400, f"four members (one past the maximum) was answered {status} {text!r}, expected 400"
    assert headers.get("x-amzn-errortype") == "BadRequestException", (
        f"four members (one past the maximum) carried x-amzn-ErrorType {headers.get('x-amzn-errortype')!r}"
    )
    assert json.loads(text) == {"reason": f"[{_REASON}]"}, (
        f"four members (one past the maximum) was refused with {text!r}, expected the reason [{_REASON}]"
    )

    status, headers, text = _post(url, _TOO_FEW, ctx.http_verify)
    assert (status, headers.get("x-amzn-errortype")) == (400, "BadRequestException"), (
        f"one member (one under the minimum) was answered {status} {headers.get('x-amzn-errortype')!r}"
    )
    assert json.loads(text) == {"reason": f"[{_FEW_REASON}]"}, (
        f"one member was refused with {text!r}, expected the reason [{_FEW_REASON}]"
    )

    # The refused body never reaches the integration: the execution log stops at validation.
    trace = apigw.test_invoke_method(
        **method, body=json.dumps(_REFUSED), headers={"Content-Type": _JSON}
    )
    log = trace.get("log", "")
    logged = [ln.split(_LOG_REASON, 1)[1].strip() for ln in log.splitlines() if _LOG_REASON in ln]
    assert trace["status"] == 400, f"TestInvokeMethod answered the refused body {trace['status']}"
    assert logged == [f"[{_REASON}]"], f"the execution log gave the reason(s) {logged!r}"
    assert _LOG_PASSED not in log and "Method response body after transformations" not in log, (
        f"the refused body passed validation in the execution log: {log[-400:]!r}"
    )

    # The legal body is still served after the refusal: only the broken member was refused.
    again = _post(url, _ACCEPTED, ctx.http_verify)
    assert (again[0], json.loads(again[2] or "null")) == (200, _SERVED), (
        f"the legal body after the refusal was answered {again[0]} {again[2]!r}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
