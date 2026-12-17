"""body-validator-enforces-a-referenced-model-bound-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "body-validator-enforces-a-referenced-model-bound-rejected"
GROUP = "request-validation"
SERVICES = ["apigateway"]

_STAGE = "refs"
_CEILING = 99
_QUANTITY = {
    "$schema": "http://json-schema.org/draft-04/schema#",
    "type": "integer",
    "minimum": 1,
    "maximum": _CEILING,
}
_SERVED = '{"basket": "filled"}'
_REFUSED = {"message": "Invalid request body"}
_REACHED = "Method response body after transformations"
_MISMATCH = "Request body does not match model schema for content type application/json: "


def _context(verify) -> ssl.SSLContext:
    """The TLS context the runner's ``http_verify`` asks for."""
    if verify is False:
        return ssl._create_unverified_context()  # noqa: S323 - the runner's own trust choice
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _send(url: str, payload: str, verify) -> tuple[int, str]:
    request = urllib.request.Request(
        url, data=payload.encode(), method="POST", headers={"Content-Type": "application/json"}
    )
    try:
        with urllib.request.urlopen(request, context=_context(verify), timeout=30) as resp:  # noqa: S310
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode()


def _settled(url: str, payload: str, verify, status: int, budget_s: float = 120.0):
    """POST until the new stage answers ``status``, then return that answer."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = _send(url, payload, verify)
        if answer[0] == status or time.monotonic() > deadline:
            return answer
        time.sleep(2)


def _drop_api(apigw, api_id: str):
    def undo() -> None:
        try:
            apigw.delete_rest_api(restApiId=api_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    return undo


def _payload(count: int) -> str:
    return json.dumps({"item": "pear", "count": count})


def _basket(api_id: str) -> dict:
    """An order schema whose count is the API's own Quantity model, by its model URL."""
    return {
        "$schema": "http://json-schema.org/draft-04/schema#",
        "type": "object",
        "required": ["item", "count"],
        "properties": {
            "item": {"type": "string"},
            "count": {"$ref": f"https://apigateway.amazonaws.com/restapis/{api_id}/models/Quantity"},
        },
    }


def _reasons(log: str) -> list[str]:
    return [line.split(_MISMATCH, 1)[1].strip() for line in log.splitlines() if _MISMATCH in line]


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A $ref to another model of the same API is enforced: a count at the referenced model's
    maximum reaches the integration and one above it is answered 400 Invalid request body.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/models-mappings-models.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-modelref-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_drop_api(apigw, api_id))

    apigw.create_model(restApiId=api_id, name="Quantity", contentType="application/json",
                       schema=json.dumps(_QUANTITY))
    apigw.create_model(restApiId=api_id, name="Basket", contentType="application/json",
                       schema=json.dumps(_basket(api_id)))
    checker = apigw.create_request_validator(
        restApiId=api_id, name="body", validateRequestBody=True, validateRequestParameters=False
    )["id"]
    root = [r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"][0]
    leaf = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="baskets")["id"]
    method = {"restApiId": api_id, "resourceId": leaf, "httpMethod": "POST"}
    apigw.put_method(**method, authorizationType="NONE", requestValidatorId=checker,
                     requestModels={"application/json": "Basket"})
    apigw.put_integration(**method, type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(**method, statusCode="200")
    apigw.put_integration_response(**method, statusCode="200",
                                   responseTemplates={"application/json": _SERVED})

    full = apigw.test_invoke_method(**method, body=_payload(_CEILING),
                                    headers={"Content-Type": "application/json"})
    assert (full["status"], full.get("body")) == (200, _SERVED), (
        f"count {_CEILING}, the referenced maximum, was answered {full['status']} {full.get('body')!r}"
    )
    assert _REACHED in full.get("log", ""), (
        f"the accepted test invoke never reached the integration: {full.get('log', '')[-300:]!r}"
    )
    over = apigw.test_invoke_method(**method, body=_payload(_CEILING + 1),
                                    headers={"Content-Type": "application/json"})
    assert (over["status"], json.loads(over.get("body") or "{}")) == (400, _REFUSED), (
        f"count {_CEILING + 1}, above the referenced maximum, was answered {over['status']} "
        f"{over.get('body')!r}"
    )
    assert _REACHED not in over.get("log", ""), (
        f"the refused test invoke still reached the integration: {over.get('log', '')[-300:]!r}"
    )
    expected = (f"[numeric instance is greater than the required maximum (maximum: {_CEILING}, "
                f"found: {_CEILING + 1})]")
    assert _reasons(over.get("log", "")) == [expected], (
        f"the refused test invoke logged {_reasons(over.get('log', ''))!r}, expected [{expected!r}]"
    )

    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.api_url(api_id, _STAGE)}/baskets"
    served = _settled(url, _payload(_CEILING), ctx.http_verify, 200)
    assert served == (200, _SERVED), f"the stage answered count {_CEILING}, the referenced maximum, with {served!r}"
    refused = _settled(url, _payload(_CEILING + 1), ctx.http_verify, 400)
    assert refused[0] == 400 and json.loads(refused[1]) == _REFUSED, (
        f"the stage answered count {_CEILING + 1}, above the referenced maximum, with {refused!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
