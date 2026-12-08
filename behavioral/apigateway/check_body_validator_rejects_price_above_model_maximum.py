"""body-validator-rejects-price-above-model-maximum."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "body-validator-rejects-price-above-model-maximum"
GROUP = "request-validation"
SERVICES = ["apigateway"]

_STAGE = "live"
_LISTING = {
    "type": "object",
    "required": ["name", "price"],
    "properties": {
        "name": {"type": "string"},
        "price": {"type": "number", "minimum": 25, "maximum": 500},
    },
}
_ACCEPTED = '{"outcome": "listed"}'
_INVALID = '{"message": "Invalid request body"}'


def _tls(verify):
    if verify is False:
        return ssl._create_unverified_context()  # noqa: S323 - the runner's own trust choice
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _post(url: str, body: str, verify) -> tuple[int, str]:
    req = urllib.request.Request(
        url, data=body.encode(), method="POST", headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(req, context=_tls(verify), timeout=30) as resp:  # noqa: S310
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode()


def _stage_answer(url: str, body: str, verify, want: int, budget_s: float = 120.0):
    """POST until the stage answers ``want``; a fresh stage can take a moment to serve."""
    deadline = time.monotonic() + budget_s
    while True:
        status, text = _post(url, body, verify)
        if status == want or time.monotonic() > deadline:
            return status, text
        time.sleep(2)


def _gone(apigw, api_id: str):
    def undo() -> None:
        try:
            apigw.delete_rest_api(restApiId=api_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


def _listing(price) -> str:
    return json.dumps({"name": "Bella", "price": price})


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A body validator enforces the model's numeric maximum: a price at the bound passes to the
    integration and one above it is answered 400 Invalid request body, in a test invoke and live.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-request-validation-set-up.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-pricemax-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_gone(apigw, api_id))

    apigw.create_model(
        restApiId=api_id, name="Listing", contentType="application/json",
        schema=json.dumps(_LISTING),
    )
    validator = apigw.create_request_validator(
        restApiId=api_id, name="body-only", validateRequestBody=True,
        validateRequestParameters=False,
    )["id"]
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="listings")["id"]
    apigw.put_method(
        restApiId=api_id, resourceId=res, httpMethod="POST", authorizationType="NONE",
        requestValidatorId=validator, requestModels={"application/json": "Listing"},
    )
    apigw.put_integration(
        restApiId=api_id, resourceId=res, httpMethod="POST", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="POST", statusCode="200")
    apigw.put_integration_response(
        restApiId=api_id, resourceId=res, httpMethod="POST", statusCode="200",
        responseTemplates={"application/json": _ACCEPTED},
    )

    def test(price):
        return apigw.test_invoke_method(
            restApiId=api_id, resourceId=res, httpMethod="POST", body=_listing(price),
            headers={"Content-Type": "application/json"},
        )

    at_bound = test(500)
    assert (at_bound["status"], at_bound.get("body")) == (200, _ACCEPTED), (
        f"price 500, the model maximum, was answered {at_bound['status']} {at_bound.get('body')!r}"
    )
    above = test(501)
    assert (above["status"], above.get("body")) == (400, _INVALID), (
        f"price 501, above the model maximum, was answered {above['status']} {above.get('body')!r}"
    )
    reached = "Method response body after transformations"
    assert reached in at_bound.get("log", ""), (
        f"the accepted test invoke's log does not show the integration request: "
        f"{at_bound.get('log', '')[-300:]!r}"
    )
    assert reached not in above.get("log", ""), (
        f"the refused test invoke still reached the integration: {above.get('log', '')[-300:]!r}"
    )
    reasons = [
        line.split(" : ", 1)[1].strip()
        for line in above.get("log", "").splitlines()
        if " : Request body does not match model schema" in line
    ]
    assert reasons == [
        "Request body does not match model schema for content type application/json: "
        "[numeric instance is greater than the required maximum (maximum: 500, found: 501)]"
    ], f"the refused test invoke logged the validation reason(s) {reasons!r}"

    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.api_url(api_id, _STAGE)}/listings"
    live_ok = _stage_answer(url, _listing(500), ctx.http_verify, 200)
    assert live_ok == (200, _ACCEPTED), f"the stage answered price 500 with {live_ok!r}"
    live_bad = _stage_answer(url, _listing(501), ctx.http_verify, 400)
    assert live_bad[0] == 400 and json.loads(live_bad[1]) == json.loads(_INVALID), (
        f"the stage answered price 501 with {live_bad!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
