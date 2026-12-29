"""integration-request-mapping-from-unknown-method-source-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "integration-request-mapping-from-unknown-method-source-rejected"
GROUP = "parameter-mapping"
SERVICES = ["apigateway"]

STAGE = "beta"
TARGET = "integration.request.header.x-ref"
GOOD_SOURCE = "method.request.body.item.ref"
BAD_SOURCE = "method.request.payload.item.ref"
_ECHO = '{"ref": "$util.escapeJavaScript($input.params(\'x-ref\'))"}'


def _refused(fn):
    """(code, message) of the refusal fn() raises; an accepted call fails the check."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {out!r}")


def _delete_or_gone(undo, *codes: str):
    """A cleanup for undo(); the resource's not-found codes mean done, anything else raises."""

    def cleanup() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return cleanup


def _calm(call, tries: int = 8):
    """call(), backing off and retrying only while it is throttled."""
    for n in range(tries):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or n == tries - 1:
                raise
            time.sleep(min(30.0, 2.0 * 2**n))


def _echoed_ref(ctx, url: str, ref: str):
    """POST {"item": {"ref": ref}} until the backend echoes ref back; raises at the deadline."""
    left = ctx.time_left()
    budget = 180.0 if left is None else max(10.0, min(180.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        try:
            r = requests.post(url, data=json.dumps({"item": {"ref": ref}}),
                              headers={"Content-Type": "application/json"}, timeout=20, verify=ctx.http_verify)
            status, text = r.status_code, r.text
        except requests.RequestException as exc:
            status, text = None, repr(exc)
        if status == 200 and text.strip() and json.loads(text) == {"ref": ref}:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"POST {url} never echoed ref {ref!r} within {budget:.0f}s; last {status!r} {text[:200]!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """PutIntegration refuses a request parameter mapped from a method.request location that does not
    exist, with BadRequestException, and the integration keeps mapping the body field it already had.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/rest-api-parameter-mapping-sources.html
    """
    ag = ctx.client("apigateway")
    api_id = _calm(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-irqsrc-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_delete_or_gone(lambda: _calm(lambda: ag.delete_rest_api(restApiId=api_id), 9),
                                   "NotFoundException"))
    assert isinstance(api_id, str) and api_id.isalnum(), f"CreateRestApi returned id {api_id!r}"
    roots = [r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/"]
    assert len(roots) == 1, f"a new REST API lists {len(roots)} root resources"
    base = ctx.rest_api_url(api_id, STAGE)

    echo = ag.create_resource(restApiId=api_id, parentId=roots[0], pathPart="echo")["id"]
    ag.put_method(restApiId=api_id, resourceId=echo, httpMethod="POST", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=echo, httpMethod="POST", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=echo, httpMethod="POST", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=echo, httpMethod="POST", statusCode="200",
                                selectionPattern="", responseTemplates={"application/json": _ECHO})

    entry = ag.create_resource(restApiId=api_id, parentId=roots[0], pathPart="entry")["id"]
    ag.put_method(restApiId=api_id, resourceId=entry, httpMethod="POST", authorizationType="NONE")

    def wire(source: str):
        return ag.put_integration(restApiId=api_id, resourceId=entry, httpMethod="POST", type="HTTP",
                                  integrationHttpMethod="POST", uri=f"{base}/echo",
                                  requestParameters={TARGET: source})

    # Positive control: the legal neighbour, a method.request.body JSONPath, is stored and served.
    wire(GOOD_SOURCE)
    ag.put_method_response(restApiId=api_id, resourceId=entry, httpMethod="POST", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=entry, httpMethod="POST", statusCode="200",
                                selectionPattern="")
    _calm(lambda: ag.create_deployment(restApiId=api_id, stageName=STAGE))
    ctx.on_cleanup(_delete_or_gone(lambda: _calm(lambda: ag.delete_stage(restApiId=api_id, stageName=STAGE)),
                                   "NotFoundException"))
    _echoed_ref(ctx, f"{base}/entry", ctx.unique_name("r-"))

    code, message = _refused(lambda: wire(BAD_SOURCE))
    assert (code, message) == ("BadRequestException", (
        "Invalid mapping expression specified: Validation Result: warnings : [], "
        f"errors : [Invalid mapping expression specified: {BAD_SOURCE}]")), (
        f"an unknown method request location must be refused; got {code!r} {message!r}")

    kept = ag.get_integration(restApiId=api_id, resourceId=entry, httpMethod="POST").get("requestParameters")
    assert kept == {TARGET: GOOD_SOURCE}, f"after the refusal the integration maps {kept!r}, expected the body source"

    _calm(lambda: ag.create_deployment(restApiId=api_id, stageName=STAGE))
    _echoed_ref(ctx, f"{base}/entry", ctx.unique_name("r-"))


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
