"""required-query-parameter-sent-blank-rejected-by-parameter-validator."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "required-query-parameter-sent-blank-rejected-by-parameter-validator"
GROUP = "request-validation"
SERVICES = ["apigateway"]

_STAGE = "probe"
_PARAM = "method.request.querystring.term"


def _teardown(undo, *not_found: str):
    """Cleanup that runs ``undo()``; it returns quietly only on the given not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _fetch(ctx, url: str):
    """(status, lower-cased headers, body) of a GET; status None when no answer came back."""
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, {k.lower(): v for k, v in exc.headers.items()}, exc.read().decode()
    except OSError:
        return None, {}, ""


def _wait_for(ctx, url: str, want_status: int, want_body: dict, budget_s: float = 150.0):
    """Re-send a GET until it answers ``want_status`` with ``want_body``; raise with the last answer."""
    left = ctx.time_left()
    budget = budget_s if left is None else max(10.0, min(budget_s, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        status, _, body = _fetch(ctx, url)
        try:
            parsed = json.loads(body) if body else None
        except ValueError:
            parsed = None
        if status == want_status and parsed == want_body:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"GET {url} never answered {want_status} {want_body!r}; last {status} {body[:200]!r}"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A parameter validator refuses a required query parameter sent with a blank value (?term=) as
    missing, serves a one-character value, and lets the blank through once it is optional.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-method-request-validation.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-blank-qs-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda a=api_id: ag.delete_rest_api(restApiId=a), "NotFoundException"))

    tree = ag.get_resources(restApiId=api_id)["items"]
    top = [r["id"] for r in tree if r["path"] == "/"]
    assert len(top) == 1, f"a new REST API listed {len(top)} root resources"
    lookup = ag.create_resource(restApiId=api_id, parentId=top[0], pathPart="lookup")["id"]

    validator = ag.create_request_validator(
        restApiId=api_id, name="paramsonly", validateRequestBody=False, validateRequestParameters=True
    )
    assert validator["validateRequestParameters"] is True, f"validator read back {validator!r}"

    ag.put_method(
        restApiId=api_id, resourceId=lookup, httpMethod="GET", authorizationType="NONE",
        requestParameters={_PARAM: True}, requestValidatorId=validator["id"],
    )
    ag.put_integration(
        restApiId=api_id, resourceId=lookup, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    ag.put_method_response(restApiId=api_id, resourceId=lookup, httpMethod="GET", statusCode="200")
    ag.put_integration_response(
        restApiId=api_id, resourceId=lookup, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": '{"term": "$input.params(\'term\')"}'},
    )
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.api_url(api_id, _STAGE)}/lookup"

    # Positive control: a present, non-blank value reaches the integration.
    _wait_for(ctx, f"{url}?term=alpha", 200, {"term": "alpha"})

    refused = {"message": "Missing required request parameters: [term]"}
    status, headers, body = _fetch(ctx, f"{url}?term=")
    assert status == 400, f"GET ?term= answered {status} {body[:200]!r}, expected 400"
    assert json.loads(body) == refused, f"GET ?term= answered body {body[:200]!r}, expected {refused!r}"
    assert headers.get("x-amzn-errortype") == "BadRequestException", (
        f"GET ?term= carried x-amzn-errortype {headers.get('x-amzn-errortype')!r}"
    )

    status, _, body = _fetch(ctx, url)
    assert (status, json.loads(body) if body else None) == (400, refused), (
        f"GET without term answered {status} {body[:200]!r}, expected 400 {refused!r}"
    )

    # Legal neighbour: the shortest non-blank value is served.
    status, _, body = _fetch(ctx, f"{url}?term=0")
    assert (status, json.loads(body) if body else None) == (200, {"term": "0"}), (
        f"GET ?term=0 answered {status} {body[:200]!r}, expected 200 {{'term': '0'}}"
    )

    # Restore: make the parameter optional, redeploy, and the identical blank request is served.
    ag.update_method(
        restApiId=api_id, resourceId=lookup, httpMethod="GET",
        patchOperations=[{"op": "replace", "path": f"/requestParameters/{_PARAM}", "value": "false"}],
    )
    method = ag.get_method(restApiId=api_id, resourceId=lookup, httpMethod="GET")
    assert method.get("requestParameters") == {_PARAM: False}, (
        f"GetMethod read requestParameters {method.get('requestParameters')!r} after the patch"
    )
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    _wait_for(ctx, f"{url}?term=", 200, {"term": ""})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
