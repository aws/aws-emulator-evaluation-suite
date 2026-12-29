"""body-validator-pattern-properties-types-every-member-whose-name-contains-the-pattern."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "body-validator-pattern-properties-types-every-member-whose-name-contains-the-pattern"
GROUP = "request-validation"
SERVICES = ["apigateway"]

_STAGE = "inv"
_MODEL = "StockCount"
# An unanchored draft-4 pattern: it applies to any member whose name contains "qty".
_COUNT_SCHEMA = {
    "$schema": "http://json-schema.org/draft-04/schema#",
    "title": _MODEL,
    "type": "object",
    "patternProperties": {"qty": {"type": "integer"}},
    "additionalProperties": {"type": "string"},
}
_STORED = '{"count": "stored"}'
# The gateway response returns the validator's reason as the response body.
_WHY_TEMPLATE = "$context.error.validationErrorString"


def _teardown(undo, *gone_codes: str):
    """Run ``undo``; only the named not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone_codes:
                return
            raise

    return run_undo


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _submit(url: str, counts: dict, verify) -> tuple[int, str, str]:
    """PUT ``counts`` as JSON: (status, x-amzn-ErrorType or '', body text)."""
    req = urllib.request.Request(
        url,
        data=json.dumps(counts).encode(),
        method="PUT",
        headers={"Content-Type": "application/json", "Accept": "application/json"},
    )
    try:
        with urllib.request.urlopen(req, context=_ssl_context(verify), timeout=30) as resp:  # noqa: S310
            return resp.status, resp.headers.get("x-amzn-ErrorType", ""), resp.read().decode()
    except urllib.error.HTTPError as err:
        return err.code, err.headers.get("x-amzn-ErrorType", ""), err.read().decode()


def _first_200(url: str, counts: dict, verify, budget_s: float) -> tuple[int, str, str]:
    """PUT until the new stage answers 200 or ``budget_s`` runs out."""
    stop = time.monotonic() + budget_s
    while True:
        got = _submit(url, counts, verify)
        if got[0] == 200 or time.monotonic() >= stop:
            return got
        time.sleep(2)


def _submit_live(url: str, counts: dict, verify) -> tuple[int, str, str]:
    """PUT once more while an edge still answers 403 Forbidden for the just-deployed stage."""
    for attempt in range(8):
        got = _submit(url, counts, verify)
        if got[:2] != (403, "ForbiddenException") or attempt == 7:
            return got
        time.sleep(min(2 ** attempt, 8))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A body validator applies an unanchored patternProperties regex to every member name containing
    it: a text value under such a name is refused 400, the same value under a non-matching name passes.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/models-mappings-models.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-method-request-validation.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-qtypat-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: apigw.delete_rest_api(restApiId=api_id), "NotFoundException"))

    apigw.create_model(restApiId=api_id, name=_MODEL, contentType="application/json",
                       schema=json.dumps(_COUNT_SCHEMA))
    checker = apigw.create_request_validator(
        restApiId=api_id, name="bodies", validateRequestBody=True, validateRequestParameters=False,
    )["id"]
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    counts_id = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="counts")["id"]
    target = {"restApiId": api_id, "resourceId": counts_id, "httpMethod": "PUT"}
    apigw.put_method(**target, authorizationType="NONE", requestValidatorId=checker,
                     requestModels={"application/json": _MODEL})
    apigw.put_integration(**target, type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(**target, statusCode="200")
    apigw.put_integration_response(**target, statusCode="200",
                                   responseTemplates={"application/json": _STORED})
    apigw.put_gateway_response(restApiId=api_id, responseType="BAD_REQUEST_BODY", statusCode="400",
                               responseTemplates={"application/json": _WHY_TEMPLATE})
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)

    url = f"{ctx.api_url(api_id, _STAGE)}/counts"
    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 60.0))
    control = _first_200(url, {"shelf_qty_left": 4, "aisle": "seven"}, ctx.http_verify, budget)
    assert control[0::2] == (200, _STORED), f"an integer under a matching name was answered {control!r}"

    neighbour = _submit_live(url, {"quantity": "four", "aisle": "seven"}, ctx.http_verify)
    assert neighbour[0::2] == (200, _STORED), (
        f"text under 'quantity', which does not contain 'qty', was answered {neighbour!r}"
    )

    refused = _submit_live(url, {"shelf_qty_left": "four", "aisle": "seven"}, ctx.http_verify)
    # The reason template escapes each double quote of the validator's text with a backslash.
    reason = r'[instance type (string) does not match any allowed primitive type (allowed: [\"integer\"])]'
    assert refused == (400, "BadRequestException", reason), (
        f"text under 'shelf_qty_left' was answered {refused!r}, expected 400 BadRequestException {reason!r}"
    )
    assert _STORED not in refused[2], f"the refused body still produced the integration reply {refused[2]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
