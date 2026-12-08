"""request-body-above-model-maximum-rejected."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "request-body-above-model-maximum-rejected"
GROUP = "request-validation"
SERVICES = ["apigateway"]

_MAX_PRICE = 100
_REFUSED = '{"message": "Invalid request body"}'
_ACCEPTED = '{"booked": true}'


def _drop_api(apigw, api_id: str) -> None:
    """DeleteRestApi, waiting out its per-account rate limit with a bounded backoff."""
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
            time.sleep(min(2 ** attempt, 30))


def _tls(verify):
    """An SSL context for ``ctx.http_verify``: True, False or a CA bundle path."""
    if verify is False:
        return ssl._create_unverified_context()
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _post(ctx, url: str, payload: dict) -> tuple:
    """POST ``payload`` as JSON; (status, body text)."""
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(), method="POST",
        headers={"Content-Type": "application/json"},
    )
    kw = {"context": _tls(ctx.http_verify)} if url.startswith("https") else {}
    try:
        with urllib.request.urlopen(req, timeout=20, **kw) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


@tags(
    "axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
    "dp:endpoint", "plane:data",
)
def run(ctx) -> None:
    """A body validator enforces a model's numeric maximum: price at the maximum reaches the
    integration, one above it gets 400 Invalid request body, in TestInvokeMethod and on the stage.
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-maxprice-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": "model-maximum-validation"},
    )["id"]
    ctx.on_cleanup(lambda: _drop_api(apigw, api_id))

    schema = {
        "$schema": "http://json-schema.org/draft-04/schema#",
        "title": "Booking",
        "type": "object",
        "properties": {"price": {"type": "number", "maximum": _MAX_PRICE}},
        "required": ["price"],
    }
    apigw.create_model(
        restApiId=api_id, name="Booking", contentType="application/json", schema=json.dumps(schema)
    )
    validator = apigw.create_request_validator(
        restApiId=api_id, name="body-only", validateRequestBody=True,
        validateRequestParameters=False,
    )["id"]
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res_id = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="bookings")["id"]
    apigw.put_method(
        restApiId=api_id, resourceId=res_id, httpMethod="POST", authorizationType="NONE",
        requestValidatorId=validator, requestModels={"application/json": "Booking"},
    )
    apigw.put_integration(
        restApiId=api_id, resourceId=res_id, httpMethod="POST", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    apigw.put_method_response(restApiId=api_id, resourceId=res_id, httpMethod="POST", statusCode="200")
    apigw.put_integration_response(
        restApiId=api_id, resourceId=res_id, httpMethod="POST", statusCode="200",
        responseTemplates={"application/json": _ACCEPTED},
    )

    def test_invoke(price):
        out = apigw.test_invoke_method(
            restApiId=api_id, resourceId=res_id, httpMethod="POST",
            headers={"Content-Type": "application/json"}, body=json.dumps({"price": price}),
        )
        return out["status"], out.get("body")

    at_max = test_invoke(_MAX_PRICE)
    assert at_max == (200, _ACCEPTED), f"price {_MAX_PRICE} through TestInvokeMethod gave {at_max!r}"
    above = test_invoke(_MAX_PRICE + 1)
    assert above == (400, _REFUSED), f"price {_MAX_PRICE + 1} through TestInvokeMethod gave {above!r}"

    deployment = apigw.create_deployment(restApiId=api_id)["id"]
    apigw.create_stage(restApiId=api_id, stageName="live", deploymentId=deployment)
    url = ctx.api_url(api_id, "live") + "/bookings"

    # A new stage can answer 403 or 404 for a few seconds before it serves its routes.
    deadline = time.monotonic() + 90
    served = _post(ctx, url, {"price": _MAX_PRICE})
    while served[0] in (403, 404) and time.monotonic() < deadline:
        time.sleep(2)
        served = _post(ctx, url, {"price": _MAX_PRICE})
    assert served == (200, _ACCEPTED), f"POST price {_MAX_PRICE} on the stage gave {served!r}"

    refused = _post(ctx, url, {"price": _MAX_PRICE + 1})
    assert refused == (400, _REFUSED), f"POST price {_MAX_PRICE + 1} on the stage gave {refused!r}"
    again = _post(ctx, url, {"price": _MAX_PRICE})
    assert again == (200, _ACCEPTED), f"price {_MAX_PRICE} after the refusal gave {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
