"""mock-request-template-url-encode-percent-encodes-utf8-query-values."""
from __future__ import annotations

import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mock-request-template-url-encode-percent-encodes-utf8-query-values"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_COMPARE = (
    "#set($encoded = $util.urlEncode($input.params('raw')))\n"
    "#if($encoded == $input.params('want'))\n"
    '{"statusCode": 200}\n'
    "#else\n"
    '{"statusCode": 409}\n'
    "#end\n"
)

# raw query value -> its application/x-www-form-urlencoded form over UTF-8 bytes
_CASES = {
    "é": "%C3%A9",
    "€": "%E2%82%AC",
    "%41": "%2541",
    "~": "%7E",
    "plain.v-1_*": "plain.v-1_*",
}


def _swallow_absent(undo, *absent_codes):
    """Run ``undo`` and accept only ``absent_codes`` as the resource being gone already."""

    def _go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return _go


def _delete_api(apigw, api_id):
    """Retry a rate-limited DeleteRestApi with growing pauses, at most 8 times."""
    pause = 2.0
    for _ in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException":
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    raise AssertionError("DeleteRestApi kept answering TooManyRequestsException")


def _probe(ctx, url, raw, want):
    resp = requests.get(url, params={"raw": raw, "want": want}, timeout=20,
                        verify=ctx.http_verify, headers={"Content-Type": "application/json"})
    try:
        outcome = resp.json().get("outcome")
    except (ValueError, AttributeError):
        outcome = None
    return resp.status_code, outcome, resp.text[:300]


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$util.urlEncode in a mock request template percent-encodes a query value's UTF-8 bytes in
    upper case, encodes '~' and a literal '%41', and leaves letters, digits and . - _ * as sent.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-urlenc-q-"), description="sim2real urlEncode of query",
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _delete_api(apigw, api_id))
    top = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    node = apigw.create_resource(restApiId=api_id, parentId=top, pathPart="encode")["id"]
    apigw.put_method(restApiId=api_id, resourceId=node, httpMethod="GET", authorizationType="NONE")
    apigw.put_integration(restApiId=api_id, resourceId=node, httpMethod="GET", type="MOCK",
                          passthroughBehavior="WHEN_NO_MATCH",
                          requestTemplates={"application/json": _COMPARE})
    for status, pattern, outcome in (("200", "", "equal"), ("409", "409", "unequal")):
        apigw.put_method_response(restApiId=api_id, resourceId=node, httpMethod="GET",
                                  statusCode=status)
        apigw.put_integration_response(
            restApiId=api_id, resourceId=node, httpMethod="GET", statusCode=status,
            selectionPattern=pattern,
            responseTemplates={"application/json": '{"outcome": "%s"}' % outcome},
        )
    stage = "enc"
    apigw.create_deployment(restApiId=api_id, stageName=stage)
    ctx.on_cleanup(_swallow_absent(lambda: apigw.delete_stage(restApiId=api_id, stageName=stage),
                                   "NotFoundException"))
    url = f"{ctx.api_url(api_id, stage)}/encode"

    # The stage may answer 403 or 404 for a short while after its first deployment.
    limit = time.monotonic() + 150
    while True:
        first = _probe(ctx, url, "é", "%C3%A9")
        if first[1] is not None:
            break
        if time.monotonic() > limit:
            raise AssertionError(f"stage never served the mock; last {first[0]}: {first[2]!r}")
        time.sleep(2)

    for raw, encoded in _CASES.items():
        got = _probe(ctx, url, raw, encoded)
        assert got[:2] == (200, "equal"), (
            f"$util.urlEncode({raw!r}) must equal {encoded!r}; the stage answered {got!r}"
        )

    lower = _probe(ctx, url, "é", "%c3%a9")
    assert lower[:2] == (409, "unequal"), (
        f"the escape is upper case, so '%c3%a9' must not match; the stage answered {lower!r}"
    )
    unencoded = _probe(ctx, url, "é", "é")
    assert unencoded[:2] == (409, "unequal"), (
        f"an encoded non-ASCII value must differ from the raw text; the stage answered {unencoded!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
