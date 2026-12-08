"""default-request-model-rejects-invalid-body-for-any-content-type."""
from __future__ import annotations

import json
import random
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "default-request-model-rejects-invalid-body-for-any-content-type"
GROUP = "request-validation"
SERVICES = ["apigateway"]

_STAGE = "live"
_ORDER_SCHEMA = {
    "$schema": "http://json-schema.org/draft-04/schema#",
    "type": "object",
    "required": ["qty"],
    "properties": {"qty": {"type": "integer"}},
}
_GOOD = b'{"qty": 3}'
_BAD = b'{"qty": "three"}'
_REFUSED = (400, '{"message": "Invalid request body"}')


def _calm(fn, *, attempts=8):
    """fn(), retried only while the control plane answers TooManyRequestsException."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == attempts - 1:
                raise
            time.sleep(min(8.0, 0.5 * 2 ** attempt) + random.uniform(0, 0.3))
    raise AssertionError("unreachable")


def _drop_api(ag, api_id):
    """Delete the REST API; only NotFoundException means it is already gone."""
    try:
        _calm(lambda: ag.delete_rest_api(restApiId=api_id), attempts=10)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _post(ctx, url, body, content_type):
    """(status, body) of a SigV4-signed POST of ``body`` as ``content_type``."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    env = ctx.subprocess_env()
    assert env.get("AWS_ACCESS_KEY_ID"), "the run handed no credentials to sign the stage call with"
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="POST", url=url, data=body,
                     headers={"Content-Type": content_type, "Accept": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    out = urllib.request.Request(url, data=body, method="POST", headers=dict(req.headers.items()))
    try:
        with urllib.request.urlopen(out, timeout=20) as resp:  # noqa: S310 - https stage URL
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()
    except urllib.error.URLError as exc:
        return None, repr(exc)


def _first_serve(ctx, url, want, *, budget_s=150.0):
    """Poll until the fresh deployment answers ``want``; only the first request waits for it."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(budget_s, left - 30) if left else budget_s)
    while True:
        got = _post(ctx, url, _GOOD, "application/json")
        if got == want:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"POST {url} answered {got!r}, never {want!r}")
        time.sleep(2)


def _post_method(ag, api_id, parent_id, part, models, validator_id):
    """POST /<part> under IAM auth with ``models`` and a MOCK integration answering 200."""
    rid = _calm(lambda: ag.create_resource(restApiId=api_id, parentId=parent_id, pathPart=part))["id"]
    _calm(lambda: ag.put_method(restApiId=api_id, resourceId=rid, httpMethod="POST",
                                authorizationType="AWS_IAM", requestValidatorId=validator_id,
                                requestModels=models))
    ok = '{"statusCode": 200}'
    _calm(lambda: ag.put_integration(restApiId=api_id, resourceId=rid, httpMethod="POST", type="MOCK",
                                     requestTemplates={"application/json": ok, "text/plain": ok}))
    _calm(lambda: ag.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="POST",
                                         statusCode="200"))
    _calm(lambda: ag.put_integration_response(
        restApiId=api_id, resourceId=rid, httpMethod="POST", statusCode="200",
        responseTemplates={"application/json": '{"accepted": "$context.resourcePath"}'}))
    return rid


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A requestModels entry keyed `$default` validates the body of every content type, so a text/plain
    body that breaks the model is refused 400; a model keyed by the request's own content type wins.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-method-settings-method-request.html
    """
    ag = ctx.client("apigateway")
    api = _calm(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-default-model-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK}))
    api_id = api["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(ag, a))

    _calm(lambda: ag.create_model(restApiId=api_id, name="Order", contentType="application/json",
                                  schema=json.dumps(_ORDER_SCHEMA)))
    validator = _calm(lambda: ag.create_request_validator(
        restApiId=api_id, name="body-only", validateRequestBody=True, validateRequestParameters=False))
    root_id = api["rootResourceId"]
    orders = _post_method(ag, api_id, root_id, "orders", {"$default": "Order"}, validator["id"])
    _post_method(ag, api_id, root_id, "drafts", {"$default": "Order", "application/json": "Empty"},
                 validator["id"])
    stored = _calm(lambda: ag.get_method(restApiId=api_id, resourceId=orders, httpMethod="POST"))
    assert stored.get("requestModels") == {"$default": "Order"}, f"GetMethod reads {stored!r}"
    _calm(lambda: ag.create_deployment(restApiId=api_id, stageName=_STAGE))

    base = ctx.api_url(api_id, _STAGE)
    _first_serve(ctx, f"{base}/orders", (200, '{"accepted": "/orders"}'))

    got = _post(ctx, f"{base}/orders", _BAD, "text/plain")
    assert got == _REFUSED, f"a text/plain body breaking the $default model got {got!r}"
    got = _post(ctx, f"{base}/orders", _GOOD, "text/plain")
    assert got == (200, '{"accepted": "/orders"}'), f"a text/plain body matching the model got {got!r}"
    got = _post(ctx, f"{base}/orders", _BAD, "application/json")
    assert got == _REFUSED, f"a JSON body breaking the $default model got {got!r}"

    # /drafts maps application/json to the permissive Empty model, which takes precedence there.
    got = _post(ctx, f"{base}/drafts", _BAD, "application/json")
    assert got == (200, '{"accepted": "/drafts"}'), f"the JSON body under the Empty model got {got!r}"
    got = _post(ctx, f"{base}/drafts", _BAD, "text/plain")
    assert got == _REFUSED, f"a text/plain body falling back to $default got {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
