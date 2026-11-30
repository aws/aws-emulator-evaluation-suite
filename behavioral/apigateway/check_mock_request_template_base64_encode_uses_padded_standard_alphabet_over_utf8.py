"""mock-request-template-base64-encode-uses-padded-standard-alphabet-over-utf8."""
from __future__ import annotations

import base64
import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mock-request-template-base64-encode-uses-padded-standard-alphabet-over-utf8"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

# The request template routes on whether base64Encode(?v=) equals the client's own ?b64= value.
_REQUEST = (
    "#if($util.base64Encode($input.params('v')) == $input.params('b64'))\n"
    "{\"statusCode\": 200}\n"
    "#else\n"
    "{\"statusCode\": 412}\n"
    "#end"
)
_ENCODED_BODY = "{\"encoded\": \"$util.base64Encode($input.params('v'))\"}"
# '???' and '~~~' encode to groups ending in '/' and '+'; the trailing two UTF-8 bytes force '='.
_VALUE = "???~~~é"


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
    """$util.base64Encode in a MOCK request template encodes the UTF-8 bytes of a parameter with the
    standard '+' and '/' alphabet and '=' padding, so the URL-safe and unpadded spellings of the same
    bytes do not compare equal to it.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    ag = ctx.client("apigateway")
    api = _paced(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-b64enc-"),
        description="sim2real base64Encode request template",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_gone_ok(lambda: _paced(lambda: ag.delete_rest_api(restApiId=api)),
                            "NotFoundException"))

    root = next(r["id"] for r in ag.get_resources(restApiId=api)["items"] if r["path"] == "/")
    leaf = _paced(lambda: ag.create_resource(restApiId=api, parentId=root, pathPart="encode"))["id"]
    _paced(lambda: ag.put_method(
        restApiId=api, resourceId=leaf, httpMethod="GET", authorizationType="NONE",
        requestParameters={"method.request.querystring.v": False,
                           "method.request.querystring.b64": False},
    ))
    _paced(lambda: ag.put_integration(
        restApiId=api, resourceId=leaf, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": _REQUEST},
    ))
    for code, pattern, body in (("200", "", _ENCODED_BODY), ("412", "412", '{"equal": false}')):
        _paced(lambda c=code: ag.put_method_response(
            restApiId=api, resourceId=leaf, httpMethod="GET", statusCode=c))
        _paced(lambda c=code, p=pattern, b=body: ag.put_integration_response(
            restApiId=api, resourceId=leaf, httpMethod="GET", statusCode=c, selectionPattern=p,
            responseTemplates={"application/json": b},
        ))

    stage = "b64"
    _paced(lambda: ag.create_deployment(restApiId=api, stageName=stage))
    ctx.on_cleanup(_gone_ok(lambda: _paced(lambda: ag.delete_stage(restApiId=api, stageName=stage)),
                            "NotFoundException"))
    url = f"{ctx.rest_api_url(api, stage)}/encode"
    verify = ctx.http_verify

    standard = base64.b64encode(_VALUE.encode("utf-8")).decode()

    deadline = time.monotonic() + 150.0
    while True:
        status, text = _get(url, {"v": _VALUE, "b64": standard}, verify)
        if status in (200, 412) or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert status == 200, (
        f"base64Encode of the value must equal the padded standard form {standard!r}, routing to "
        f"200; got {status!r} {text[:300]!r}"
    )
    assert json.loads(text) == {"encoded": standard}, (
        f"the response template's base64Encode must render {standard!r}; got {text[:300]!r}"
    )

    url_safe = base64.urlsafe_b64encode(_VALUE.encode("utf-8")).decode()
    for spelling in (url_safe, standard.rstrip("=")):
        status, text = _get(url, {"v": _VALUE, "b64": spelling}, verify)
        assert (status, text) == (412, '{"equal": false}'), (
            f"{spelling!r} is not the standard padded encoding {standard!r}, so the template must "
            f"route to 412; got {status!r} {text[:300]!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
