"""integration-response-mapping-from-unknown-body-source-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "integration-response-mapping-from-unknown-body-source-rejected"
GROUP = "parameter-mapping"
SERVICES = ["apigateway"]

STAGE = "edge"
HEADER = "method.response.header.X-Ticket"
GOOD_SOURCE = "integration.response.body.ticket.ref"
BAD_SOURCE = "integration.response.payload.ticket.ref"


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _drop(undo, *codes: str):
    """Teardown calling undo(); only the listed not-found codes count as already deleted."""

    def cleanup() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return cleanup


def _paced(call, tries: int = 8):
    """call(), retried with backoff only on TooManyRequestsException."""
    for n in range(tries):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or n == tries - 1:
                raise
            time.sleep(min(30.0, 2.0 * 2**n))


def _ticket_header(ctx, url: str, expected: str):
    """GET url until it answers 200 with X-Ticket equal to expected; raises at the deadline."""
    left = ctx.time_left()
    budget = 180.0 if left is None else max(10.0, min(180.0, left - 60.0))
    deadline = time.monotonic() + budget
    while True:
        try:
            r = requests.get(url, timeout=20, verify=ctx.http_verify)
            status, got = r.status_code, r.headers.get("X-Ticket")
        except requests.RequestException as exc:
            status, got = None, repr(exc)
        if status == 200 and got == expected:
            return
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"GET {url} never answered 200 with X-Ticket {expected!r} in {budget:.0f}s; last {status!r} {got!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """PutIntegrationResponse refuses a header mapping whose source is not integration.response.header,
    .body or a static value, with BadRequestException, and leaves the stored body mapping in force.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/rest-api-parameter-mapping-sources.html
    """
    ag = ctx.client("apigateway")
    ref = ctx.unique_name("tk-")
    api_id = _paced(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-irsrc-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_drop(lambda: _paced(lambda: ag.delete_rest_api(restApiId=api_id), 9), "NotFoundException"))
    assert isinstance(api_id, str) and api_id.isalnum(), f"CreateRestApi returned id {api_id!r}"
    roots = [r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/"]
    assert len(roots) == 1, f"a new REST API lists {len(roots)} root resources"
    base = ctx.rest_api_url(api_id, STAGE)

    desk = ag.create_resource(restApiId=api_id, parentId=roots[0], pathPart="desk")["id"]
    ag.put_method(restApiId=api_id, resourceId=desk, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=desk, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=desk, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=desk, httpMethod="GET", statusCode="200",
                                selectionPattern="",
                                responseTemplates={"application/json": json.dumps({"ticket": {"ref": ref}})})

    lobby = ag.create_resource(restApiId=api_id, parentId=roots[0], pathPart="lobby")["id"]
    ag.put_method(restApiId=api_id, resourceId=lobby, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=lobby, httpMethod="GET", type="HTTP",
                       integrationHttpMethod="GET", uri=f"{base}/desk")
    ag.put_method_response(restApiId=api_id, resourceId=lobby, httpMethod="GET", statusCode="200",
                           responseParameters={HEADER: False})

    # Positive control: the legal neighbour, a body JSONPath source, is stored and served.
    ag.put_integration_response(restApiId=api_id, resourceId=lobby, httpMethod="GET", statusCode="200",
                                selectionPattern="", responseParameters={HEADER: GOOD_SOURCE})
    _paced(lambda: ag.create_deployment(restApiId=api_id, stageName=STAGE))
    ctx.on_cleanup(_drop(lambda: _paced(lambda: ag.delete_stage(restApiId=api_id, stageName=STAGE)),
                         "NotFoundException"))
    _ticket_header(ctx, f"{base}/lobby", ref)

    code, message = _refusal(lambda: ag.put_integration_response(
        restApiId=api_id, resourceId=lobby, httpMethod="GET", statusCode="200",
        selectionPattern="", responseParameters={HEADER: BAD_SOURCE}))
    assert (code, message) == ("BadRequestException", (
        "Invalid mapping expression specified: Validation Result: warnings : [], "
        f"errors : [Invalid mapping expression specified: {BAD_SOURCE}]")), (
        f"an unknown mapping source must be refused; got {code!r} {message!r}")

    kept = ag.get_integration_response(restApiId=api_id, resourceId=lobby, httpMethod="GET",
                                       statusCode="200").get("responseParameters")
    assert kept == {HEADER: GOOD_SOURCE}, f"after the refusal the stored mapping is {kept!r}, expected the body source"

    # A redeployment after the refusal still serves the body-sourced header.
    _paced(lambda: ag.create_deployment(restApiId=api_id, stageName=STAGE))
    _ticket_header(ctx, f"{base}/lobby", ref)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
