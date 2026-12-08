"""imported-minimum-compression-size-compresses-only-bodies-at-or-above-it."""
from __future__ import annotations

import gzip
import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "imported-minimum-compression-size-compresses-only-bodies-at-or-above-it"
GROUP = "import"
SERVICES = ["apigateway"]

_THRESHOLD = 1024
_GONE = ("NotFoundException",)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """The x-amazon-apigateway-minimum-compression-size import extension sets the API's threshold:
    the stage gzips a body at the threshold for a gzip-accepting caller and leaves a smaller one as is.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-gzip-compression-decompression.html
    """
    ag = ctx.client("apigateway")
    at = json.dumps({"pad": "a" * (_THRESHOLD - 11)})
    below = json.dumps({"pad": "b" * (_THRESHOLD - 12)})
    assert (len(at), len(below)) == (_THRESHOLD, _THRESHOLD - 1), (len(at), len(below))
    title = ctx.unique_name("sim2real-gzip-")
    doc = {
        "swagger": "2.0",
        "info": {"title": title, "version": "1"},
        "x-amazon-apigateway-minimum-compression-size": _THRESHOLD,
        "paths": {"/at": _mock_get(at), "/below": _mock_get(below)},
    }
    api_id = _retry(ag.import_rest_api, body=json.dumps(doc).encode(),
                    parameters={"endpointConfigurationTypes": "REGIONAL"})["id"]
    ctx.on_cleanup(lambda: _delete_api(ag, api_id))
    _retry(ag.tag_resource, resourceArn=f"arn:aws:apigateway:{ctx.region}::/restapis/{api_id}",
           tags={"sim2real": CHECK})
    got = ag.get_rest_api(restApiId=api_id).get("minimumCompressionSize")
    assert got == _THRESHOLD, f"GetRestApi minimumCompressionSize {got!r} after the import"

    _retry(ag.create_deployment, restApiId=api_id, stageName="live")
    base = ctx.rest_api_url(api_id, "live")
    gz = {"Accept-Encoding": "gzip"}

    status, enc, raw = _poll_raw(ctx, f"{base}/at", gz)
    assert (status, enc) == (200, "gzip"), f"/at with gzip accepted answered {status} encoding {enc!r}"
    assert gzip.decompress(raw).decode() == at, f"the gzipped /at body decodes to {raw[:80]!r}"

    status, enc, raw = _raw(ctx, f"{base}/below", gz)
    assert (status, enc, raw.decode()) == (200, None, below), (
        f"a body one byte under the threshold answered {status} encoding {enc!r} "
        f"body {raw[:80]!r}"
    )

    status, enc, raw = _raw(ctx, f"{base}/at", {"Accept-Encoding": "identity"})
    assert (status, enc, raw.decode()) == (200, None, at), (
        f"/at for a caller not accepting gzip answered {status} encoding {enc!r} body {raw[:80]!r}"
    )


def _mock_get(body: str) -> dict:
    return {
        "get": {
            "produces": ["application/json"],
            "responses": {"200": {"description": "ok"}},
            "x-amazon-apigateway-integration": {
                "type": "mock",
                "requestTemplates": {"application/json": '{"statusCode": 200}'},
                "responses": {"default": {"statusCode": "200",
                                          "responseTemplates": {"application/json": body}}},
            },
        }
    }


def _retry(fn, **kw):
    """Call ``fn`` through the control plane's per-account request rate."""
    for attempt in range(8):
        try:
            return fn(**kw)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(8.0, 1.0 * (2 ** attempt)))
    raise AssertionError("unreachable")


def _delete_api(ag, api_id: str) -> None:
    """DeleteRestApi admits one call per 30 s per account, so a throttle waits its turn."""
    deadline = time.monotonic() + 240
    while True:
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in _GONE:
                return
            if code != "TooManyRequestsException" or time.monotonic() > deadline:
                raise
            time.sleep(2)


def _raw(ctx, url: str, headers: dict):
    """(status, Content-Encoding, the undecoded body bytes)."""
    r = requests.get(url, headers=headers, timeout=20, verify=ctx.http_verify, stream=True)
    body = r.raw.read(decode_content=False)
    return r.status_code, r.headers.get("content-encoding"), body


def _poll_raw(ctx, url: str, headers: dict, budget_s: float = 180.0):
    """``_raw`` until the new stage stops answering 403/404 while it reaches the edge."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            last = _raw(ctx, url, headers)
            if last[0] not in (403, 404):
                return last
        except requests.RequestException as exc:
            last = (None, None, repr(exc).encode())
        if time.monotonic() > deadline:
            return last
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
