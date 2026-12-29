"""body-validator-max-length-counts-characters-not-utf8-bytes-rejected."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "body-validator-max-length-counts-characters-not-utf8-bytes-rejected"
GROUP = "request-validation"
SERVICES = ["apigateway"]

_STAGE = "tags"
_MAX = 3
_JSON = "application/json"
_MODEL = {
    "$schema": "http://json-schema.org/draft-04/schema#",
    "type": "object",
    "required": ["code"],
    "properties": {"code": {"type": "string", "maxLength": _MAX}},
}
# Two UTF-8 bytes per character: three of them are six bytes but three characters.
_AT_LIMIT = "é" * _MAX
_PAST_LIMIT = "é" * (_MAX + 1)
_ACCEPTED = '{"stored": true}'
_ID10 = re.compile(r"[a-z0-9]{10}")  # REST API ids
_ID6TO10 = re.compile(r"[a-z0-9]{6,10}")  # resource and request validator ids
_REFUSAL = {"message": "Invalid request body"}
_MISMATCH = "Request body does not match model schema for content type application/json: "


def _tls(verify) -> ssl.SSLContext:
    """TLS context honouring the runner's ``http_verify`` choice."""
    if verify is False:
        return ssl._create_unverified_context()  # noqa: S323 - the runner's own trust choice
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _post(url: str, code: str, verify):
    """(status, lowercased headers, text) of a UTF-8 JSON POST; (None, {}, "") on no answer."""
    data = json.dumps({"code": code}, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(url, data=data, method="POST", headers={"Content-Type": _JSON})
    try:
        with urllib.request.urlopen(req, context=_tls(verify), timeout=30) as resp:  # noqa: S310
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read().decode()
    except OSError:
        return None, {}, ""


def _until(url: str, code: str, verify, want: int, budget_s: float):
    """POST until the fresh stage answers ``want``; raises with the last answer on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = _post(url, code, verify)
        if answer[0] == want:
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"the stage never answered {want} within {budget_s}s: {answer!r}")
        time.sleep(2)


def _remove_api(apigw, api_id: str):
    """DeleteRestApi; it is rate limited, so a 429 backs off (at most 8 tries)."""

    def undo() -> None:
        pause = 2.0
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
            time.sleep(pause)
            pause = min(pause * 2, 30.0)

    return undo


def _test_invoke(apigw, method: dict, code: str) -> dict:
    body = json.dumps({"code": code}, ensure_ascii=False)
    return apigw.test_invoke_method(**method, body=body, headers={"Content-Type": _JSON})


def _reasons(log: str) -> list[str]:
    """The schema-mismatch reasons a test invoke log records, one per refusing line."""
    return [line.split(_MISMATCH, 1)[1].strip() for line in log.splitlines() if _MISMATCH in line]


def _json(text: str):
    try:
        return json.loads(text)
    except ValueError:
        return text


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A body validator measures maxLength in characters, not UTF-8 bytes: three two-byte characters
    under maxLength 3 reach the integration, four are refused 400 Invalid request body before it.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-method-request-validation.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-maxlen-"),
        description="sim2real maxLength in characters",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_remove_api(apigw, api_id))
    assert isinstance(api_id, str) and _ID10.fullmatch(api_id), (
        f"a REST API id is 10 lowercase alphanumerics, got {api_id!r}"
    )

    apigw.create_model(restApiId=api_id, name="Label", contentType=_JSON, schema=json.dumps(_MODEL))
    validator = apigw.create_request_validator(
        restApiId=api_id, name="body-only", validateRequestBody=True,
        validateRequestParameters=False,
    )["id"]
    assert isinstance(validator, str) and _ID6TO10.fullmatch(validator), (
        f"a request validator id is 6 to 10 lowercase alphanumerics, got {validator!r}"
    )
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    assert isinstance(root, str) and _ID6TO10.fullmatch(root), (
        f"a resource id is 6 to 10 lowercase alphanumerics, got {root!r}"
    )
    labels = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="labels")["id"]
    assert isinstance(labels, str) and _ID6TO10.fullmatch(labels), (
        f"a resource id is 6 to 10 lowercase alphanumerics, got {labels!r}"
    )
    method = {"restApiId": api_id, "resourceId": labels, "httpMethod": "POST"}
    apigw.put_method(**method, authorizationType="NONE", requestValidatorId=validator,
                     requestModels={_JSON: "Label"})
    apigw.put_integration(**method, type="MOCK", requestTemplates={_JSON: '{"statusCode": 200}'})
    apigw.put_method_response(**method, statusCode="200")
    apigw.put_integration_response(**method, statusCode="200", responseTemplates={_JSON: _ACCEPTED})

    fits = _test_invoke(apigw, method, _AT_LIMIT)
    assert (fits["status"], _reasons(fits.get("log", ""))) == (200, []), (
        f"a test invoke of {_AT_LIMIT!r} must pass validation, got {fits['status']!r} "
        f"{_reasons(fits.get('log', ''))!r}"
    )
    over = _test_invoke(apigw, method, _PAST_LIMIT)
    reason = f'[string "{_PAST_LIMIT}" is too long (length: {_MAX + 1}, maximum allowed: {_MAX})]'
    assert (over["status"], _reasons(over.get("log", ""))) == (400, [reason]), (
        f"a test invoke of {_PAST_LIMIT!r} must be refused with the reason {reason!r}, got "
        f"{over['status']!r} {_reasons(over.get('log', ''))!r}"
    )

    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.api_url(api_id, _STAGE)}/labels"
    left = ctx.time_left()
    budget = 120.0 if left is None else max(10.0, min(120.0, left - 90.0))

    status, _, text = _until(url, _AT_LIMIT, ctx.http_verify, 200, budget)
    assert _json(text) == json.loads(_ACCEPTED), (
        f"{_MAX} two-byte characters under maxLength {_MAX} must reach the integration and get "
        f"{_ACCEPTED!r}, got ({status!r}, {text!r})"
    )

    status, headers, text = _post(url, _PAST_LIMIT, ctx.http_verify)
    assert (status, _json(text)) == (400, _REFUSAL), (
        f"{_MAX + 1} characters, one past maxLength {_MAX}, must be refused 400 {_REFUSAL!r}, "
        f"got ({status!r}, {text!r})"
    )
    assert headers.get("x-amzn-errortype") == "BadRequestException", (
        f"the refusal must name BadRequestException, got {headers.get('x-amzn-errortype')!r}"
    )

    status, _, text = _post(url, "abcd", ctx.http_verify)
    assert (status, _json(text)) == (400, _REFUSAL), (
        f"four ASCII characters must be refused like four two-byte ones, got ({status!r}, {text!r})"
    )

    status, _, text = _post(url, _AT_LIMIT, ctx.http_verify)
    assert (status, _json(text)) == (200, json.loads(_ACCEPTED)), (
        f"the at-limit body must still be accepted after the refusals, got ({status!r}, {text!r})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
