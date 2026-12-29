"""body-validator-draft4-property-dependency-refuses-card-without-billing-address."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.auth import SigV4Auth
from botocore.awsrequest import AWSRequest
from botocore.credentials import Credentials
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "body-validator-draft4-property-dependency-refuses-card-without-billing-address"
GROUP = "request-validation"
SERVICES = ["apigateway"]

_STAGE = "checkout"
_ACCEPTED = {"accepted": "mock"}
_REFUSED = {"message": "Invalid request body"}
# Draft-4 property dependency: naming "card" obliges "billing_address", never the reverse.
_SCHEMA = {
    "$schema": "http://json-schema.org/draft-04/schema#",
    "title": "Payment",
    "type": "object",
    "properties": {
        "card": {"type": "string"},
        "billing_address": {"type": "string"},
    },
    "dependencies": {"card": ["billing_address"]},
}


def _tls(verify) -> ssl.SSLContext:
    """An SSL context honouring the runner's verify setting."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _signed_post(ctx, url: str, body: dict) -> tuple[int | None, dict | str | None]:
    """POST ``body`` as JSON, SigV4-signed for execute-api; ``(None, None)`` when no answer came."""
    env = ctx.subprocess_env()
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"],
                        env.get("AWS_SESSION_TOKEN"))
    data = json.dumps(body).encode()
    req = AWSRequest(method="POST", url=url, data=data,
                     headers={"Content-Type": "application/json", "Accept": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    raw = urllib.request.Request(url, data=data, method="POST", headers=dict(req.headers.items()))
    try:
        with urllib.request.urlopen(raw, context=_tls(ctx.http_verify), timeout=30) as resp:  # noqa: S310
            status, text = resp.status, resp.read().decode()
    except urllib.error.HTTPError as err:
        status, text = err.code, err.read().decode()
    except OSError:
        return None, None
    try:
        return status, json.loads(text)
    except ValueError:
        return status, text


def _until_served(ctx, url: str, body: dict) -> tuple[int | None, dict | str | None]:
    """Send the accepted control until the new stage serves it, then return that answer."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(120.0, left - 60.0))
    delay = 1.0
    while True:
        status, payload = _signed_post(ctx, url, body)
        # A fresh stage answers 403/404 or not at all until its deployment propagates.
        if status is not None and status not in (403, 404):
            return status, payload
        if time.monotonic() > deadline:
            raise AssertionError(f"the new stage never served the control; last answer {status!r} {payload!r}")
        time.sleep(delay)
        delay = min(2.0, delay * 1.5)


def _drop_api(apigw, api_id: str):
    """Delete the REST API; DeleteRestApi is rate-limited per account, so 429 backs off."""

    def undo() -> None:
        delay = 2.0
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
            time.sleep(delay)
            delay = min(16.0, delay * 2)

    return undo


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A draft-4 property dependency in a body model refuses a card with no billing address
    with 400 Invalid request body, while the address alone, both, or neither reach the mock.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-method-request-validation.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-behav-apigw-dep-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_drop_api(apigw, api_id))
    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")

    apigw.create_model(restApiId=api_id, name="Payment", contentType="application/json",
                       schema=json.dumps(_SCHEMA))
    validator = apigw.create_request_validator(
        restApiId=api_id, name="body-only", validateRequestBody=True,
        validateRequestParameters=False,
    )["id"]
    apigw.put_method(restApiId=api_id, resourceId=root, httpMethod="POST",
                     authorizationType="AWS_IAM", requestValidatorId=validator,
                     requestModels={"application/json": "Payment"})
    apigw.put_integration(restApiId=api_id, resourceId=root, httpMethod="POST", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=root, httpMethod="POST",
                              statusCode="200")
    apigw.put_integration_response(restApiId=api_id, resourceId=root, httpMethod="POST",
                                   statusCode="200",
                                   responseTemplates={"application/json": json.dumps(_ACCEPTED)})
    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = ctx.api_url(api_id, _STAGE)

    both = {"card": "4111-test", "billing_address": "1 Example Way"}
    served = _until_served(ctx, url, both)
    assert served == (200, _ACCEPTED), (
        f"a body naming card and billing_address was answered {served!r}, expected {(200, _ACCEPTED)!r}"
    )

    address_only = _signed_post(ctx, url, {"billing_address": "1 Example Way"})
    assert address_only == (200, _ACCEPTED), (
        f"billing_address alone, which the dependency does not constrain, was answered {address_only!r}"
    )

    neither = _signed_post(ctx, url, {})
    assert neither == (200, _ACCEPTED), (
        f"an empty object, naming neither property, was answered {neither!r}"
    )

    refused = _signed_post(ctx, url, {"card": "4111-test"})
    assert refused == (400, _REFUSED), (
        f"card without billing_address was answered {refused!r}, expected {(400, _REFUSED)!r}"
    )

    again = _signed_post(ctx, url, both)
    assert again == (200, _ACCEPTED), (
        f"after the refusal, card with billing_address was answered {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
