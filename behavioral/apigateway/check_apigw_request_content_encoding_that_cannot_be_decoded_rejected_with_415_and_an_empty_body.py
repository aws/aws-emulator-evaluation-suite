"""apigw-request-content-encoding-that-cannot-be-decoded-rejected-with-415-and-an-empty-body."""
from __future__ import annotations

import gzip
import json
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "apigw-request-content-encoding-that-cannot-be-decoded-rejected-with-415-and-an-empty-body"
GROUP = "request-payload-compression"
SERVICES = ["apigateway"]

_SCENARIO = "apigw-request-undecodable"
_PICKED = "201"
_DEFAULT = "200"
_PAYLOAD = json.dumps({"code": 201}).encode()




def _delete_api(apigw, api_id: str) -> None:
    """DeleteRestApi is rate limited per account: back off on that answer only, bounded."""
    for attempt in range(10):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 30))


def _post(url: str, body: bytes, headers: dict) -> tuple[int, bytes]:
    """POST ``body`` as given: urllib neither compresses nor re-encodes it."""
    req = urllib.request.Request(url, data=body, method="POST", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read()


def _build(ctx, apigw) -> str:
    """A REST API whose POST /pick MOCK answers with the status code the request body names."""
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-undecodable-"), endpointConfiguration={"types": ["REGIONAL"]},
        minimumCompressionSize=1024, tags={"sim2real": _SCENARIO},
    )["id"]
    ctx.on_cleanup(lambda: _delete_api(apigw, api_id))
    root = next(i["id"] for i in apigw.get_resources(restApiId=api_id)["items"] if i["path"] == "/")
    res = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="pick")["id"]
    apigw.put_method(restApiId=api_id, resourceId=res, httpMethod="POST", authorizationType="NONE")
    apigw.put_integration(
        restApiId=api_id, resourceId=res, httpMethod="POST", type="MOCK",
        requestTemplates={"application/json": "{\"statusCode\": $input.json('$.code')}"})
    for code, pattern in ((_DEFAULT, None), (_PICKED, _PICKED)):
        apigw.put_method_response(restApiId=api_id, resourceId=res, httpMethod="POST",
                                  statusCode=code)
        extra = {} if pattern is None else {"selectionPattern": pattern}
        apigw.put_integration_response(
            restApiId=api_id, resourceId=res, httpMethod="POST", statusCode=code,
            responseTemplates={"application/json": json.dumps({"served": code})}, **extra)
    apigw.create_deployment(restApiId=api_id, stageName="live")
    return api_id


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A request whose Content-Encoding names gzip over a body that is not gzip, or names an encoding
    the gateway does not decode, is answered 415 with no body, and a real gzip body is still served.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-gzip-compression-decompression.html
    """
    apigw = ctx.client("apigateway")
    api_id = _build(ctx, apigw)
    url = f"{ctx.rest_api_url(api_id, 'live')}/pick"
    json_type = {"Content-Type": "application/json"}
    packed = gzip.compress(_PAYLOAD)

    deadline = time.monotonic() + 180
    while True:
        status, body = _post(url, packed, {**json_type, "Content-Encoding": "gzip"})
        if status == int(_PICKED):
            break
        assert time.monotonic() < deadline, (
            f"the stage never served the gzip control: {status!r} {body!r}"
        )
        time.sleep(2)
    assert json.loads(body) == {"served": _PICKED}, f"the gzip control was served {body!r}"

    refused = {
        "gzip over a plain body": (_PAYLOAD, "gzip"),
        "an encoding the gateway does not decode": (packed, "br"),
    }
    for label, (payload, encoding) in refused.items():
        status, body = _post(url, payload, {**json_type, "Content-Encoding": encoding})
        assert status == 415, f"{label} was answered {status!r} {body!r}, expected 415"
        assert body == b"", f"{label} was answered 415 with a body: {body!r}"

    status, body = _post(url, packed, {**json_type, "Content-Encoding": "gzip"})
    assert status == int(_PICKED), f"the gzip control after the refusals was answered {status!r} {body!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
