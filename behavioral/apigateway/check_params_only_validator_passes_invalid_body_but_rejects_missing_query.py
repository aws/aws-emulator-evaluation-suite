"""params-only-validator-passes-invalid-body-but-rejects-missing-query."""
from __future__ import annotations

import json
import random
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "params-only-validator-passes-invalid-body-but-rejects-missing-query"
GROUP = "request-validation"
SERVICES = ["apigateway"]

_STAGE = "live"
_TICKET_SCHEMA = {
    "$schema": "http://json-schema.org/draft-04/schema#",
    "type": "object",
    "required": ["title"],
    "properties": {"title": {"type": "string", "minLength": 1}},
    "additionalProperties": False,
}
_VALID = b'{"title": "printer jam"}'
_INVALID = b'{"title": 7, "extra": true}'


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


def _send(ctx, url, body):
    """(status, body) of a SigV4-signed JSON POST to the stage."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    env = ctx.subprocess_env()
    assert env.get("AWS_ACCESS_KEY_ID"), "the run handed no credentials to sign the stage call with"
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN"))
    headers = {"Content-Type": "application/json", "Accept": "application/json"}
    req = AWSRequest(method="POST", url=url, data=body, headers=headers)
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    out = urllib.request.Request(url, data=body, method="POST", headers=dict(req.headers.items()))
    try:
        with urllib.request.urlopen(out, timeout=20) as resp:  # noqa: S310 - https stage URL
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()
    except urllib.error.URLError as exc:
        return None, repr(exc)


def _wait_served(ctx, url, want, *, budget_s=150.0):
    """Poll a valid request until the new deployment answers ``want``."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(budget_s, left - 30) if left else budget_s)
    while True:
        got = _send(ctx, url, _VALID)
        if got == want:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"POST {url} answered {got!r}, never {want!r}")
        time.sleep(2)


def _ticket_method(ag, api_id, parent_id, part, validator_id):
    """POST /<part> requiring ?tenant, modelled by Ticket, validated by ``validator_id``, MOCK 201."""
    rid = _calm(lambda: ag.create_resource(restApiId=api_id, parentId=parent_id, pathPart=part))["id"]
    _calm(lambda: ag.put_method(
        restApiId=api_id, resourceId=rid, httpMethod="POST", authorizationType="AWS_IAM",
        requestValidatorId=validator_id, requestParameters={"method.request.querystring.tenant": True},
        requestModels={"application/json": "Ticket"}))
    _calm(lambda: ag.put_integration(
        restApiId=api_id, resourceId=rid, httpMethod="POST", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 201}'}))
    _calm(lambda: ag.put_method_response(restApiId=api_id, resourceId=rid, httpMethod="POST",
                                         statusCode="201"))
    _calm(lambda: ag.put_integration_response(
        restApiId=api_id, resourceId=rid, httpMethod="POST", statusCode="201",
        responseTemplates={"application/json": '{"filed": "$input.params(\'tenant\')"}'}))


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A validator created with validateRequestParameters only echoes those flags and, at the stage,
    refuses a request missing its required query string yet passes a body that breaks the method's
    model, which a twin method under a validate-everything validator refuses.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-request-validation-set-up.html
    """
    ag = ctx.client("apigateway")
    api = _calm(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-params-only-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK}))
    api_id = api["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(ag, a))

    _calm(lambda: ag.create_model(restApiId=api_id, name="Ticket", contentType="application/json",
                                  schema=json.dumps(_TICKET_SCHEMA)))
    params_only = _calm(lambda: ag.create_request_validator(
        restApiId=api_id, name="params-only", validateRequestBody=False, validateRequestParameters=True))
    everything = _calm(lambda: ag.create_request_validator(
        restApiId=api_id, name="everything", validateRequestBody=True, validateRequestParameters=True))
    assert (params_only["name"], params_only["validateRequestBody"],
            params_only["validateRequestParameters"]) == ("params-only", False, True), (
        f"CreateRequestValidator answered {params_only!r}")
    assert (everything["validateRequestBody"], everything["validateRequestParameters"]) == (True, True), (
        f"CreateRequestValidator answered {everything!r}")
    listed = {v["id"]: (v["name"], v["validateRequestBody"], v["validateRequestParameters"])
              for v in _calm(lambda: ag.get_request_validators(restApiId=api_id, limit=500))["items"]}
    assert listed == {params_only["id"]: ("params-only", False, True),
                      everything["id"]: ("everything", True, True)}, f"GetRequestValidators lists {listed!r}"

    root_id = api["rootResourceId"]
    _ticket_method(ag, api_id, root_id, "tickets", params_only["id"])
    _ticket_method(ag, api_id, root_id, "audits", everything["id"])
    _calm(lambda: ag.create_deployment(restApiId=api_id, stageName=_STAGE))

    base = ctx.api_url(api_id, _STAGE)
    _wait_served(ctx, f"{base}/tickets?tenant=acme", (201, '{"filed": "acme"}'))

    got = _send(ctx, f"{base}/tickets?tenant=acme", _INVALID)
    assert got == (201, '{"filed": "acme"}'), f"the params-only method refused a body it should not check: {got!r}"
    got = _send(ctx, f"{base}/tickets", _VALID)
    assert got == (400, '{"message": "Missing required request parameters: [tenant]"}'), (
        f"the params-only method without ?tenant answered {got!r}")

    got = _send(ctx, f"{base}/audits?tenant=acme", _INVALID)
    assert got == (400, '{"message": "Invalid request body"}'), (
        f"the validate-everything twin answered the model-breaking body with {got!r}")
    got = _send(ctx, f"{base}/audits?tenant=acme", _VALID)
    assert got == (201, '{"filed": "acme"}'), f"the twin refused a valid request: {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
