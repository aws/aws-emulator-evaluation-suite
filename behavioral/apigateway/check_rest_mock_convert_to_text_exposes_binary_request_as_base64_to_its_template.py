"""rest-mock-convert-to-text-exposes-binary-request-as-base64-to-its-template."""
from __future__ import annotations

import base64
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-mock-convert-to-text-exposes-binary-request-as-base64-to-its-template"
GROUP = "binary-payloads"
SERVICES = ["apigateway"]

_OCTET = "application/octet-stream"
_PLAIN = "text/plain"
_STAGE = "blobs"
# Bytes that are not valid UTF-8, so only an exact base64 of the raw body can match.
_SENT = bytes([0x00, 0xFF, 0xFE, 0x80, 0x7F, 0x0A]) + b"frame"
_OTHER = bytes([0x00, 0xFF, 0xFE, 0x81, 0x7F, 0x0A]) + b"frame"
_TEXT = "plain-frame"
_ID10 = re.compile(r"[a-z0-9]{10}")  # REST API ids
_ID6TO10 = re.compile(r"[a-z0-9]{6,10}")  # resource ids
_ANSWERS = {"200": "saw-base64-of-the-bytes", "202": "saw-the-text-as-sent", "404": "saw-neither"}


def _tls(verify) -> ssl.SSLContext:
    """TLS context honouring the runner's ``http_verify`` choice."""
    if verify is False:
        return ssl._create_unverified_context()  # noqa: S323 - the runner's own trust choice
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _post(url: str, body: bytes, content_type: str, verify):
    """(status, lowercased headers, raw body) of a POST asking for octet-stream back."""
    req = urllib.request.Request(
        url, data=body, method="POST", headers={"Content-Type": content_type, "Accept": _OCTET}
    )
    try:
        with urllib.request.urlopen(req, context=_tls(verify), timeout=30) as resp:  # noqa: S310
            return resp.status, {k.lower(): v for k, v in resp.headers.items()}, resp.read()
    except urllib.error.HTTPError as err:
        return err.code, {k.lower(): v for k, v in err.headers.items()}, err.read()
    except OSError:
        return None, {}, b""


def _until_served(url: str, body: bytes, verify, want: int, budget_s: float):
    """POST until the fresh stage answers ``want``; raises with the last answer on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = _post(url, body, _OCTET, verify)
        if answer[0] == want:
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"the stage never answered {want} within {budget_s}s: {answer!r}")
        time.sleep(2)


def _remove_api(apigw, api_id: str):
    """DeleteRestApi; it is rate limited, so a 429 backs off (at most 8 tries)."""

    def undo() -> None:
        pause = 2.0
        for attempt in range(8):
            try:
                apigw.delete_rest_api(restApiId=api_id)
                return
            except ClientError as exc:
                code = exc.response["Error"]["Code"]
                if code == "NotFoundException":
                    return
                if code != "TooManyRequestsException" or attempt == 7:
                    raise
            time.sleep(pause)
            pause = min(pause * 2, 30.0)

    return undo


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """Under CONVERT_TO_TEXT a mock template sees a binary-typed body as the base64 of its exact
    bytes and a text-typed body as sent, and a text answer is returned unchanged to a binary Accept.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-payload-encodings-workflow.html
    """
    apigw = ctx.client("apigateway")
    api_id = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-b64req-"),
        description="sim2real binary request conversion",
        binaryMediaTypes=[_OCTET],
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_remove_api(apigw, api_id))
    assert isinstance(api_id, str) and _ID10.fullmatch(api_id), (
        f"a REST API id is 10 lowercase alphanumerics, got {api_id!r}"
    )

    root = next(r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    assert isinstance(root, str) and _ID6TO10.fullmatch(root), (
        f"a resource id is 6 to 10 lowercase alphanumerics, got {root!r}"
    )
    blob = apigw.create_resource(restApiId=api_id, parentId=root, pathPart="blob")["id"]
    assert isinstance(blob, str) and _ID6TO10.fullmatch(blob), (
        f"a resource id is 6 to 10 lowercase alphanumerics, got {blob!r}"
    )
    method = {"restApiId": api_id, "resourceId": blob, "httpMethod": "POST"}
    template = (
        f'#if($input.body == "{base64.b64encode(_SENT).decode()}")\n'
        '{"statusCode": 200}\n'
        f'#elseif($input.body == "{_TEXT}")\n'
        '{"statusCode": 202}\n'
        "#else\n"
        '{"statusCode": 404}\n'
        "#end"
    )
    apigw.put_method(**method, authorizationType="NONE")
    apigw.put_integration(
        **method, type="MOCK", contentHandling="CONVERT_TO_TEXT", passthroughBehavior="NEVER",
        requestTemplates={_OCTET: template, _PLAIN: template},
    )
    for status, answer in _ANSWERS.items():
        apigw.put_method_response(**method, statusCode=status)
        apigw.put_integration_response(
            **method, statusCode=status, contentHandling="CONVERT_TO_TEXT",
            responseTemplates={_OCTET: answer},
            **({} if status == "200" else {"selectionPattern": status}),
        )
    read = apigw.get_integration(**method)
    assert read.get("contentHandling") == "CONVERT_TO_TEXT", (
        f"GetIntegration contentHandling must read 'CONVERT_TO_TEXT', got {read.get('contentHandling')!r}"
    )

    apigw.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = f"{ctx.api_url(api_id, _STAGE)}/blob"
    left = ctx.time_left()
    budget = 120.0 if left is None else max(10.0, min(120.0, left - 90.0))

    _, _, body = _until_served(url, _SENT, ctx.http_verify, 200, budget)
    assert body == _ANSWERS["200"].encode(), (
        f"the binary body must reach the template as its base64 and select 200 "
        f"{_ANSWERS['200']!r}, got {body!r}"
    )

    status, _, body = _post(url, _OTHER, _OCTET, ctx.http_verify)
    assert (status, body) == (404, _ANSWERS["404"].encode()), (
        "a binary body one byte different must miss the base64 comparison and get 404 "
        f"{_ANSWERS['404']!r}, got ({status!r}, {body!r})"
    )

    status, _, body = _post(url, _TEXT.encode(), _PLAIN, ctx.http_verify)
    assert (status, body) == (202, _ANSWERS["202"].encode()), (
        f"a {_PLAIN} body is not a binary media type, so the template must see it unencoded and "
        f"select 202 {_ANSWERS['202']!r}, got ({status!r}, {body!r})"
    )

    status, _, body = _post(url, _SENT, _OCTET, ctx.http_verify)
    assert (status, body) == (200, _ANSWERS["200"].encode()), (
        f"the original bytes must still match after the miss, got ({status!r}, {body!r})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
