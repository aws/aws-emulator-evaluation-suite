"""mock-request-template-parse-json-routes-status-and-unmapped-content-type-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mock-request-template-parse-json-routes-status-and-unmapped-content-type-rejected"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

# The envelope field holds JSON as a string; only $util.parseJson turns it into something the
# template can index, so the status a MOCK answers with comes from inside the stringified value.
_TEMPLATE = (
    "#set($inner = $util.parseJson($input.path('$.envelope')))\n"
    "#if($input.path('$.shape') == \"list\")\n"
    "{\"statusCode\": $inner[1]}\n"
    "#else\n"
    "{\"statusCode\": $inner.route.code}\n"
    "#end"
)
_ROUTED = ("200", "201", "202")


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


def _post(url: str, body: str, content_type: str, verify):
    """One POST to the stage: (status, headers, text)."""
    answer = requests.post(
        url, data=body.encode(), headers={"Content-Type": content_type}, timeout=20, verify=verify
    )
    return answer.status_code, answer.headers, answer.text


def _first_live(url: str, body: str, want: int, verify, *, budget_s: float = 150.0):
    """POST until the new stage answers ``want``; raise at the deadline with the last answer."""
    deadline = time.monotonic() + budget_s
    while True:
        status, _, text = _post(url, body, "application/json", verify)
        if status == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"stage at {url} never answered {want} within {budget_s}s; last {status!r} {text[:200]!r}"
            )
        time.sleep(2.0)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """A MOCK request template's $util.parseJson turns a stringified JSON field into an object or list
    whose nested value sets the response status, and with passthrough NEVER the same body sent as
    text/plain is refused 415 before any template runs.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integration-passthrough-behaviors.html
    """
    ag = ctx.client("apigateway")
    api = _paced(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-parsejson-"),
        description="sim2real parseJson request template",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_gone_ok(lambda: _paced(lambda: ag.delete_rest_api(restApiId=api)),
                            "NotFoundException"))

    root = next(r["id"] for r in ag.get_resources(restApiId=api)["items"] if r["path"] == "/")
    leaf = _paced(lambda: ag.create_resource(restApiId=api, parentId=root, pathPart="route"))["id"]
    _paced(lambda: ag.put_method(restApiId=api, resourceId=leaf, httpMethod="POST",
                                 authorizationType="NONE"))
    _paced(lambda: ag.put_integration(
        restApiId=api, resourceId=leaf, httpMethod="POST", type="MOCK",
        passthroughBehavior="NEVER", requestTemplates={"application/json": _TEMPLATE},
    ))
    for code in _ROUTED:
        _paced(lambda c=code: ag.put_method_response(
            restApiId=api, resourceId=leaf, httpMethod="POST", statusCode=c))
        _paced(lambda c=code: ag.put_integration_response(
            restApiId=api, resourceId=leaf, httpMethod="POST", statusCode=c,
            selectionPattern="" if c == "200" else c,
            responseTemplates={"application/json": f'{{"served": "{c}"}}'},
        ))

    stage = "parse"
    _paced(lambda: ag.create_deployment(restApiId=api, stageName=stage))
    ctx.on_cleanup(_gone_ok(lambda: _paced(lambda: ag.delete_stage(restApiId=api, stageName=stage)),
                            "NotFoundException"))
    url = f"{ctx.rest_api_url(api, stage)}/route"
    verify = ctx.http_verify

    as_object = json.dumps({"shape": "map", "envelope": json.dumps(
        {"route": {"code": 201}, "note": 'a "quoted" note'})})
    as_list = json.dumps({"shape": "list", "envelope": json.dumps([200, 202, 299])})
    _first_live(url, as_object, 201, verify)

    status, _, text = _post(url, as_object, "application/json", verify)
    assert (status, text) == (201, '{"served": "201"}'), (
        f"route.code inside the parsed object is 201, so the stage must answer 201 with its "
        f"template; got {status!r} {text[:200]!r}"
    )
    status, _, text = _post(url, as_list, "application/json", verify)
    assert (status, text) == (202, '{"served": "202"}'), (
        f"element [1] of the parsed list is 202, so the stage must answer 202; got {status!r} "
        f"{text[:200]!r}"
    )

    status, headers, text = _post(url, as_object, "text/plain", verify)
    assert status == 415, (
        f"passthrough NEVER with no text/plain template must refuse the body with 415; got "
        f"{status!r} {text[:200]!r}"
    )
    assert json.loads(text) == {"message": "Unsupported Media Type"}, (
        f"the 415 body must carry the Unsupported Media Type message; got {text[:200]!r}"
    )
    # AWS classifies this 415 under the generic bad-request error type.
    assert headers.get("x-amzn-ErrorType") == "BadRequestException", (
        f"the 415 must name BadRequestException; got {headers.get('x-amzn-ErrorType')!r}"
    )

    status, _, text = _post(url, as_object, "application/json", verify)
    assert (status, text) == (201, '{"served": "201"}'), (
        f"the refused content type must leave the JSON route intact; got {status!r} {text[:200]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
