"""mock-request-template-escape-javascript-escapes-quotes-backslash-and-slash."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mock-request-template-escape-javascript-escapes-quotes-backslash-and-slash"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

# The request template compares the escaped form of ?text= with ?want= and routes on the result.
_REQUEST = (
    "#set($escaped = $util.escapeJavaScript($input.params('text')))\n"
    "#if($escaped == $input.params('want'))\n"
    "{\"statusCode\": 200}\n"
    "#else\n"
    "{\"statusCode\": 409}\n"
    "#end"
)
# escapeJavaScript turns ' into \' which JSON does not allow; the guide's replaceAll undoes it.
_ECHO = (
    "{\"echo\": \"$util.escapeJavaScript($input.params('text')).replaceAll(\"\\\\'\",\"'\")\"}"
)
_TEXT = 'say_"hi"_C:\\dir/sub_it\'s\tend'


def _js_escaped(text: str) -> str:
    """JavaScript string escaping of an ASCII value: quotes, backslash, slash and tab."""
    table = {'"': '\\"', "'": "\\'", "\\": "\\\\", "/": "\\/", "\t": "\\t"}
    return "".join(table.get(ch, ch) for ch in text)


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


def _get(url: str, query: dict, verify):
    """One GET to the stage: (status, text)."""
    answer = requests.get(url, params=query, timeout=20, verify=verify)
    return answer.status_code, answer.text


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$util.escapeJavaScript in a MOCK request template escapes double and single quotes, backslash,
    slash and tab exactly as JavaScript string rules do, and the unescaped value is not equal to it;
    the response template's escaped echo parses as JSON back to the original query value.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    ag = ctx.client("apigateway")
    api = _paced(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-escapejs-"),
        description="sim2real escapeJavaScript request template",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_gone_ok(lambda: _paced(lambda: ag.delete_rest_api(restApiId=api)),
                            "NotFoundException"))

    root = next(r["id"] for r in ag.get_resources(restApiId=api)["items"] if r["path"] == "/")
    leaf = _paced(lambda: ag.create_resource(restApiId=api, parentId=root, pathPart="escape"))["id"]
    _paced(lambda: ag.put_method(
        restApiId=api, resourceId=leaf, httpMethod="GET", authorizationType="NONE",
        requestParameters={"method.request.querystring.text": False,
                           "method.request.querystring.want": False},
    ))
    _paced(lambda: ag.put_integration(
        restApiId=api, resourceId=leaf, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": _REQUEST},
    ))
    for code, pattern, body in (("200", "", _ECHO), ("409", "409", '{"matched": false}')):
        _paced(lambda c=code: ag.put_method_response(
            restApiId=api, resourceId=leaf, httpMethod="GET", statusCode=c))
        _paced(lambda c=code, p=pattern, b=body: ag.put_integration_response(
            restApiId=api, resourceId=leaf, httpMethod="GET", statusCode=c, selectionPattern=p,
            responseTemplates={"application/json": b},
        ))

    stage = "esc"
    _paced(lambda: ag.create_deployment(restApiId=api, stageName=stage))
    ctx.on_cleanup(_gone_ok(lambda: _paced(lambda: ag.delete_stage(restApiId=api, stageName=stage)),
                            "NotFoundException"))
    url = f"{ctx.rest_api_url(api, stage)}/escape"
    verify = ctx.http_verify
    escaped = _js_escaped(_TEXT)

    deadline = time.monotonic() + 150.0
    while True:
        status, text = _get(url, {"text": _TEXT, "want": escaped}, verify)
        if status in (200, 409) or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert status == 200, (
        f"the template's escapeJavaScript of the text must equal {escaped!r}, routing to 200; got "
        f"{status!r} {text[:300]!r}"
    )
    echoed = json.loads(text)
    assert echoed == {"echo": _TEXT}, (
        f"the escaped echo must decode as JSON back to the text sent, {_TEXT!r}; got {text[:300]!r}"
    )

    status, text = _get(url, {"text": _TEXT, "want": _TEXT}, verify)
    assert (status, text) == (409, '{"matched": false}'), (
        f"the unescaped text differs from its escaped form, so the template must route to 409; got "
        f"{status!r} {text[:300]!r}"
    )

    plain = "plain_text_0"
    status, text = _get(url, {"text": plain, "want": plain}, verify)
    assert status == 200 and json.loads(text) == {"echo": plain}, (
        f"a value with nothing to escape must equal its escaped form; got {status!r} {text[:300]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
