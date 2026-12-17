"""request-template-parse-json-decodes-string-escapes-and-unmapped-type-rejected."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-template-parse-json-decodes-string-escapes-and-unmapped-type-rejected"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_DECODE = (
    "#set($doc = $util.parseJson($input.path('$.blob')))\n"
    "#if($doc.text == $input.path('$.expect'))\n"
    '{"statusCode": 200}\n'
    "#else\n"
    '{"statusCode": 409}\n'
    "#end\n"
)

# The JSON text inside blob spells each escape out; parseJson must turn it into the character.
_ESCAPED = r'say \"hi\" caf\u00e9 a\/b back\\slash'
_DECODED = 'say "hi" café a/b back\\slash'


def _undo_unless_absent(undo, *absent_codes):
    """A cleanup for ``undo`` that tolerates only the given not-found codes."""

    def _call():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return _call


def _drop_rest_api(apigw, api_id):
    """Delete the API, pausing longer after each rate refusal; give up after 8 tries."""
    gap = 2.0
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
        time.sleep(gap)
        gap = min(gap * 2, 30.0)
    raise AssertionError("the REST API could not be deleted within 8 rate-limited attempts")


def _submit(ctx, url, expect, content_type="application/json"):
    body = json.dumps({"blob": '{"text": "%s"}' % _ESCAPED, "expect": expect})
    resp = requests.post(url, data=body, timeout=20, verify=ctx.http_verify,
                         headers={"Content-Type": content_type})
    try:
        doc = resp.json()
    except ValueError:
        doc = None
    return resp.status_code, doc, resp.text[:300]


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$util.parseJson in a request template decodes \\" \\u00e9 \\/ and \\\\ in a stringified field,
    and with WHEN_NO_TEMPLATES and a JSON template defined a text/plain body is refused 415.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integration-passthrough-behaviors.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-pjesc-"), description="sim2real parseJson escapes",
        endpointConfiguration={"types": ["REGIONAL"]}, tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda: _drop_rest_api(apigw, api_id))
    base = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res = apigw.create_resource(restApiId=api_id, parentId=base, pathPart="decode")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="POST", authorizationType="NONE")
    apigw.put_integration(restApiId=api_id, resourceId=res, httpMethod="POST", type="MOCK",
                          passthroughBehavior="WHEN_NO_TEMPLATES",
                          requestTemplates={"application/json": _DECODE})
    for status, pattern, mark in (("200", "", "same"), ("409", "409", "different")):
        apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="POST",
                                  statusCode=status)
        apigw.put_integration_response(
            restApiId=api_id, resourceId=res, httpMethod="POST", statusCode=status,
            selectionPattern=pattern,
            responseTemplates={"application/json": '{"mark": "%s"}' % mark},
        )
    stage = "pj"
    apigw.create_deployment(restApiId=api_id, stageName=stage)
    ctx.on_cleanup(_undo_unless_absent(
        lambda: apigw.delete_stage(restApiId=api_id, stageName=stage), "NotFoundException"))
    url = f"{ctx.api_url(api_id, stage)}/decode"

    # A fresh stage may answer 403 or 404 before its deployment is live.
    stop = time.monotonic() + 150
    while True:
        decoded = _submit(ctx, url, _DECODED)
        if isinstance(decoded[1], dict) and "mark" in decoded[1]:
            break
        if time.monotonic() > stop:
            raise AssertionError(f"stage never served the mock; last {decoded[0]}: {decoded[2]!r}")
        time.sleep(2)
    assert (decoded[0], decoded[1]) == (200, {"mark": "same"}), (
        f"parseJson must decode the escapes to {_DECODED!r}; the stage answered {decoded!r}"
    )

    literal = _submit(ctx, url, _ESCAPED)
    assert (literal[0], literal[1]) == (409, {"mark": "different"}), (
        f"the decoded text must not equal the escaped source {_ESCAPED!r}; got {literal!r}"
    )

    refused = _submit(ctx, url, _DECODED, content_type="text/plain")
    assert (refused[0], refused[1]) == (415, {"message": "Unsupported Media Type"}), (
        f"text/plain has no template under WHEN_NO_TEMPLATES and must be refused 415 "
        f"'Unsupported Media Type'; got {refused!r}"
    )

    control = _submit(ctx, url, _DECODED)
    assert (control[0], control[1]) == (200, {"mark": "same"}), (
        f"the same body sent as application/json must still pass; got {control!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
