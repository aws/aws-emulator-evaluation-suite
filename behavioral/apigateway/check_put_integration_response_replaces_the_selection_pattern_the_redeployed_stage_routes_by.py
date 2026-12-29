"""put-integration-response-replaces-the-selection-pattern-the-redeployed-stage-routes-by."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-integration-response-replaces-the-selection-pattern-the-redeployed-stage-routes-by"
GROUP = "integration-responses"
SERVICES = ["apigateway"]

# The mock's status is the "code" query parameter the caller sends.
_REQUEST_TEMPLATE = "{\"statusCode\": $input.params('code')}"


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _backoff(fn, attempts: int = 8):
    """Call ``fn``; retry TooManyRequestsException alone, with exponential backoff."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == attempts - 1:
                raise
            time.sleep(min(2 ** attempt, 16))
    raise AssertionError("unreachable")


def _remove_api(ag, api_id: str) -> None:
    try:
        _backoff(lambda: ag.delete_rest_api(restApiId=api_id))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _get(url: str, verify):
    """``(status, body)`` of a GET, ``(None, reason)`` when the connection gave no HTTP answer."""
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ssl_context(verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except OSError as exc:
        return None, repr(exc)


def _await_branch(ctx, url: str, status: int, branch: str) -> None:
    """GET until the stage answers ``status`` with body ``{"branch": branch}``; raise at the deadline."""
    left = ctx.time_left()
    left = 240.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(180.0, left - 60.0))
    while True:
        got, text = _get(url, ctx.http_verify)
        try:
            body = json.loads(text) if got is not None else None
        except ValueError:
            body = None
        if got == status and body == {"branch": branch}:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"GET {url} expected {status} with branch {branch!r}; last was {got!r}: {text[:300]!r}")
        time.sleep(1.5)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """PutIntegrationResponse returns the statusCode and selectionPattern it was given; a second put on
    that statusCode replaces the pattern, and the redeployed stage routes backend codes by the new one.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_PutIntegrationResponse.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/how-to-mock-integration.html
    """
    ag = ctx.client("apigateway")
    api = _backoff(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-selpattern-"),
        description="sim2real selection pattern replace",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK}))
    api_id = api["id"]
    ctx.on_cleanup(lambda a=api_id: _remove_api(ag, a))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"REST API id has an unexpected form: {api_id!r}"

    res = _backoff(lambda: ag.create_resource(
        restApiId=api_id, parentId=api["rootResourceId"], pathPart="pick"))["id"]
    _backoff(lambda: ag.put_method(
        restApiId=api_id, resourceId=res, httpMethod="GET", authorizationType="NONE"))
    _backoff(lambda: ag.put_integration(
        restApiId=api_id, resourceId=res, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": _REQUEST_TEMPLATE}))
    for code in ("200", "400"):
        _backoff(lambda c=code: ag.put_method_response(
            restApiId=api_id, resourceId=res, httpMethod="GET", statusCode=c))
    _backoff(lambda: ag.put_integration_response(
        restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="200", selectionPattern="",
        responseTemplates={"application/json": '{"branch": "fallback"}'}))

    first = _backoff(lambda: ag.put_integration_response(
        restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="400", selectionPattern="404",
        responseTemplates={"application/json": '{"branch": "old"}'}))
    assert (first.get("statusCode"), first.get("selectionPattern")) == ("400", "404"), (
        f"first PutIntegrationResponse returned statusCode={first.get('statusCode')!r}, "
        f"selectionPattern={first.get('selectionPattern')!r}")

    stage = "sp" + re.sub(r"[^a-z0-9]", "", ctx.unique_name("s").lower())[-10:]
    _backoff(lambda: ag.create_deployment(restApiId=api_id, stageName=stage))
    base = f"{ctx.api_url(api_id, stage)}/pick"
    _await_branch(ctx, f"{base}?code=404", 400, "old")
    _await_branch(ctx, f"{base}?code=409", 200, "fallback")

    second = _backoff(lambda: ag.put_integration_response(
        restApiId=api_id, resourceId=res, httpMethod="GET", statusCode="400", selectionPattern="409",
        responseTemplates={"application/json": '{"branch": "new"}'}))
    assert (second.get("statusCode"), second.get("selectionPattern")) == ("400", "409"), (
        f"second PutIntegrationResponse returned statusCode={second.get('statusCode')!r}, "
        f"selectionPattern={second.get('selectionPattern')!r}")

    integ = ag.get_integration(restApiId=api_id, resourceId=res, httpMethod="GET")
    assert "integrationResponses" in integ, f"GetIntegration carries no integrationResponses: {integ!r}"
    responses = integ["integrationResponses"]
    assert sorted(responses) == ["200", "400"], (
        f"a second put on 400 must replace, not add: integration responses are {sorted(responses)!r}")
    stored = responses["400"]
    assert (stored.get("selectionPattern"), stored.get("responseTemplates")) == (
        "409", {"application/json": '{"branch": "new"}'}), f"GetIntegration holds 400 as {stored!r}"

    _backoff(lambda: ag.create_deployment(restApiId=api_id, stageName=stage))
    _await_branch(ctx, f"{base}?code=409", 400, "new")
    _await_branch(ctx, f"{base}?code=404", 200, "fallback")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
