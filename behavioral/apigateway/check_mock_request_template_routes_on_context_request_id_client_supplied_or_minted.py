"""mock-request-template-routes-on-context-request-id-client-supplied-or-minted."""
from __future__ import annotations

import json
import re
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mock-request-template-routes-on-context-request-id-client-supplied-or-minted"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
# 201: the id equals the client's x-expect header; 200: a minted lowercase UUID; 422: anything else.
_REQUEST = (
    "#set($rid = $context.requestId)\n"
    "#if($rid == $input.params('x-expect'))\n"
    "{\"statusCode\": 201}\n"
    f"#elseif($rid.matches(\"{_UUID}\"))\n"
    "{\"statusCode\": 200}\n"
    "#else\n"
    "{\"statusCode\": 422}\n"
    "#end"
)
_ID_BODY = "{\"id\": \"$context.requestId\"}"


def _gone_ok(delete, *missing: str):
    """Cleanup that tolerates only the resource's own not-found codes and raises on anything else."""

    def undo() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return undo


def _paced(call, *, attempts: int = 8):
    """Run ``call`` again only while the control plane answers TooManyRequestsException."""
    for n in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or n == attempts - 1:
                raise
            time.sleep(min(6.0, 0.5 * 2**n))
    raise AssertionError("unreachable")


def _get(url: str, headers: dict, verify):
    """One GET to the stage: (status, the x-amzn-RequestId header, the rendered id)."""
    answer = requests.get(url, headers=headers, timeout=20, verify=verify)
    try:
        rendered = json.loads(answer.text).get("id")
    except ValueError:
        rendered = f"<unparsed {answer.text[:200]!r}>"
    return answer.status_code, answer.headers.get("x-amzn-RequestId"), rendered


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A MOCK request template reading $context.requestId sees the client's x-amzn-RequestId when one
    is sent and otherwise a minted lowercase UUID, the same id the response template renders and the
    x-amzn-RequestId response header carries.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    ag = ctx.client("apigateway")
    api = _paced(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-reqid-"),
        description="sim2real requestId request template",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_gone_ok(lambda: _paced(lambda: ag.delete_rest_api(restApiId=api)),
                            "NotFoundException"))

    root = next(r["id"] for r in ag.get_resources(restApiId=api)["items"] if r["path"] == "/")
    leaf = _paced(lambda: ag.create_resource(restApiId=api, parentId=root, pathPart="ident"))["id"]
    _paced(lambda: ag.put_method(
        restApiId=api, resourceId=leaf, httpMethod="GET", authorizationType="NONE",
        requestParameters={"method.request.header.x-expect": False},
    ))
    _paced(lambda: ag.put_integration(
        restApiId=api, resourceId=leaf, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": _REQUEST},
    ))
    for code, pattern in (("200", ""), ("201", "201"), ("422", "422")):
        _paced(lambda c=code: ag.put_method_response(
            restApiId=api, resourceId=leaf, httpMethod="GET", statusCode=c))
        _paced(lambda c=code, p=pattern: ag.put_integration_response(
            restApiId=api, resourceId=leaf, httpMethod="GET", statusCode=c, selectionPattern=p,
            responseTemplates={"application/json": _ID_BODY},
        ))

    stage = "ident"
    _paced(lambda: ag.create_deployment(restApiId=api, stageName=stage))
    ctx.on_cleanup(_gone_ok(lambda: _paced(lambda: ag.delete_stage(restApiId=api, stageName=stage)),
                            "NotFoundException"))
    url = f"{ctx.rest_api_url(api, stage)}/ident"
    verify = ctx.http_verify
    supplied = ctx.unique_name("trace-")
    other = ctx.unique_name("trace-other-")

    deadline = time.monotonic() + 150.0
    while True:
        status, header, rendered = _get(
            url, {"x-amzn-RequestId": supplied, "x-expect": supplied}, verify)
        if status in (200, 201, 422) or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert (status, rendered, header) == (201, supplied, supplied), (
        f"a client-supplied x-amzn-RequestId must be the template's $context.requestId, matching "
        f"x-expect (201) and rendered and returned unchanged; got status {status!r}, rendered "
        f"{rendered!r}, header {header!r}"
    )

    status, header, rendered = _get(url, {"x-expect": supplied}, verify)
    assert status == 200, (
        f"with no client id the template must see a minted lowercase UUID (200); got {status!r}, "
        f"rendered {rendered!r}"
    )
    assert re.fullmatch(_UUID, rendered or "") and rendered == header, (
        f"the minted id must be one UUID in both the body and x-amzn-RequestId; got body "
        f"{rendered!r}, header {header!r}"
    )

    status, header, rendered = _get(url, {"x-amzn-RequestId": other, "x-expect": supplied}, verify)
    assert (status, rendered, header) == (422, other, other), (
        f"a client id that is neither x-expect nor a UUID must route to 422 and still be the id "
        f"rendered and returned; got status {status!r}, rendered {rendered!r}, header {header!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
