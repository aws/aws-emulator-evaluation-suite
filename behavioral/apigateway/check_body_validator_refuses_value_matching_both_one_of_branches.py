"""body-validator-refuses-value-matching-both-one-of-branches."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "body-validator-refuses-value-matching-both-one-of-branches"
GROUP = "request-validation"
SERVICES = ["apigateway"]

_STAGE = "v1"
# A short code and an all-digit code; "4821" is both, "QX7" only the first.
_SCHEMA = {
    "$schema": "http://json-schema.org/draft-04/schema#",
    "title": "Voucher",
    "type": "object",
    "required": ["code"],
    "properties": {
        "code": {
            "oneOf": [
                {"type": "string", "maxLength": 5},
                {"type": "string", "pattern": "^[0-9]+$"},
            ]
        }
    },
}
_ONE_BRANCH = json.dumps({"code": "QX7"})
_BOTH_BRANCHES = json.dumps({"code": "4821"})
_OK_REPLY = '{"voucher": "applied"}'
_REFUSAL = {"message": "Invalid request body"}
_REACHED = "Method response body after transformations"
_REASON = "Request body does not match model schema for content type application/json: "


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _context(verify) -> ssl.SSLContext:
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    if verify is False:
        return ssl._create_unverified_context()  # noqa: S323 - the runner's own trust setting
    return ssl.create_default_context()


def _send(url: str, payload: str, verify) -> tuple[int, dict, str]:
    """POST ``payload`` as JSON; the status, the response headers and the body text."""
    request = urllib.request.Request(
        url, data=payload.encode(), method="POST", headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(request, context=_context(verify), timeout=30) as reply:  # noqa: S310
            return reply.status, dict(reply.headers), reply.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read().decode()


def _first_served(url: str, payload: str, verify, budget_s: float = 120.0):
    """Send until the new stage serves the control body with 200; a deployment needs a moment."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = _send(url, payload, verify)
        if answer[0] == 200:
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"the stage never served the control body: {answer!r}")
        time.sleep(2)


def _reasons(log: str) -> list[str]:
    return [line.split(_REASON, 1)[1].strip() for line in log.splitlines() if _REASON in line]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A body validator applies oneOf as exactly one: a code matching one branch reaches the
    integration and a code matching both branches is answered 400 before it.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/models-mappings-models.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-oneof-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))

    apigw.create_model(
        restApiId=api_id, name="Voucher", contentType="application/json",
        schema=json.dumps(_SCHEMA),
    )
    checker = apigw.create_request_validator(
        restApiId=api_id, name="bodies", validateRequestBody=True, validateRequestParameters=False,
    )["id"]
    items = apigw.get_resources(restApiId=api_id)["items"]
    root_id = [r["id"] for r in items if r["path"] == "/"][0]
    voucher_id = apigw.create_resource(restApiId=api_id, parentId=root_id, pathPart="voucher")["id"]
    where = {"restApiId": api_id, "resourceId": voucher_id, "httpMethod": "POST"}
    apigw.put_method(
        **where, authorizationType="NONE", requestValidatorId=checker,
        requestModels={"application/json": "Voucher"},
    )
    apigw.put_integration(
        **where, type="MOCK", requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    apigw.put_method_response(**where, statusCode="200")
    apigw.put_integration_response(
        **where, statusCode="200", responseTemplates={"application/json": _OK_REPLY},
    )

    headers = {"Content-Type": "application/json"}
    single = apigw.test_invoke_method(**where, body=_ONE_BRANCH, headers=headers)
    assert (single["status"], single.get("body")) == (200, _OK_REPLY), (
        f"a code matching one branch was answered {single['status']} {single.get('body')!r}"
    )
    assert _REACHED in single.get("log", ""), (
        f"the accepted invoke's log never reached the integration: {single.get('log', '')[-300:]!r}"
    )

    double = apigw.test_invoke_method(**where, body=_BOTH_BRANCHES, headers=headers)
    assert double["status"] == 400, (
        f"a code matching both branches was answered {double['status']}, expected 400"
    )
    assert json.loads(double.get("body") or "null") == _REFUSAL, (
        f"a code matching both branches was answered {double.get('body')!r}, expected {_REFUSAL}"
    )
    assert _REACHED not in double.get("log", ""), (
        f"the refused invoke still reached the integration: {double.get('log', '')[-300:]!r}"
    )
    assert _reasons(double.get("log", "")) == [
        "[instance failed to match exactly one schema (matched 2 out of 2)]"
    ], f"the refused invoke logged the validation reason(s) {_reasons(double.get('log', ''))!r}"

    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.api_url(api_id, _STAGE)}/voucher"
    live_ok = _first_served(url, _ONE_BRANCH, ctx.http_verify)
    assert live_ok[2] == _OK_REPLY, f"the stage served a one-branch code with {live_ok[2]!r}"
    status, reply_headers, text = _send(url, _BOTH_BRANCHES, ctx.http_verify)
    assert status == 400, f"the stage answered a two-branch code with {status} {text!r}"
    assert json.loads(text) == _REFUSAL, f"the stage refused a two-branch code with {text!r}"
    kind = {k.lower(): v for k, v in reply_headers.items()}.get("x-amzn-errortype")
    assert kind == "BadRequestException", (
        f"the stage's refusal carried x-amzn-ErrorType {kind!r}, expected BadRequestException"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
