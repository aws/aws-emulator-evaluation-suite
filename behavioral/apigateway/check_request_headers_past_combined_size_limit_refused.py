"""request-headers-past-combined-size-limit-refused."""
from __future__ import annotations

import http.client
import socket
import ssl
import time
import urllib.parse

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-headers-past-combined-size-limit-refused"
GROUP = "request-limits"
SERVICES = ["apigateway"]

# The documented bound on the combined size of a request's header names, values and line endings.
_LIMIT = 20480
_REFUSAL = (413, f"HTTP header is larger than {_LIMIT} bytes.")
# Each header line stays small, so only the combined size, never one line's length, is at stake.
_LINE = 1000


def _budget_s(ctx, cap_s):
    """A wait's timeout: cap_s, bounded by the runner's remaining time less 5 s."""
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 5.0))


def _teardown(undo, *not_found):
    """A cleanup running undo() that returns only on the resource's own not-found codes."""
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _padded(host, total):
    """Host, Accept and as many small X-Pad-NN lines as bring the client's header bytes to total."""
    lines = [("Host", host), ("Accept", "application/json")]
    rest = total - sum(len(k) + 2 + len(v) + 2 for k, v in lines)
    n = 0
    while rest > 0:
        name = f"X-Pad-{n:02d}"
        size = min(_LINE, rest)
        lines.append((name, "p" * (size - len(name) - 4)))
        rest -= size
        n += 1
    assert sum(len(k) + 2 + len(v) + 2 for k, v in lines) == total, "padding arithmetic is off"
    return lines


def _get(ctx, url, headers):
    """GET url sending exactly the given header lines; (status, body text)."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme == "https":
        verify = ctx.http_verify
        context = ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)
        conn = http.client.HTTPSConnection(parts.hostname, parts.port or 443, timeout=30, context=context)
    else:
        conn = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=30)
    try:
        conn.putrequest("GET", parts.path or "/", skip_host=True, skip_accept_encoding=True)
        for k, v in headers:
            conn.putheader(k, v)
        conn.endheaders()
        resp = conn.getresponse()
        return resp.status, resp.read().decode(errors="replace")
    finally:
        conn.close()


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A REST stage serves 19000 bytes of headers in small lines and refuses 20481 with 413; only
    these two sides of the 20480-byte bound are graded, not the exact accepted maximum.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-execution-service-limits-table.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-hdrsize-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(_teardown(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))

    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200")
    # The template counts the pad headers the integration received, so a served answer proves
    # every header line reached it.
    ag.put_integration_response(
        restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": (
            '#set($n = 0)#foreach($h in $input.params().header.keySet())'
            '#if($h.startsWith("X-Pad-"))#set($n = $n + 1)#end#end{"pads": $n}'
        )},
    )
    stage = "limits"
    ag.create_deployment(restApiId=api_id, stageName=stage, description="sim2real header bound")
    ctx.on_cleanup(_teardown(lambda: ag.delete_stage(restApiId=api_id, stageName=stage),
                             "NotFoundException"))

    url = ctx.rest_api_url(api_id, stage) + "/"
    host = urllib.parse.urlsplit(url).netloc
    # AWS counts header bytes beyond those the client sends, so a request of exactly 20480
    # client bytes is already refused: the served side is a loose lower bound, not the limit.
    under = _padded(host, _LIMIT - 1480)
    over = _padded(host, _LIMIT + 1)
    under_pads = sum(1 for k, _ in under if k.startswith("X-Pad-"))

    # A new API's host resolves and its stage serves only once both have propagated: poll a
    # small request, waiting through a name that does not resolve yet.
    deadline = time.monotonic() + _budget_s(ctx, 180)
    while True:
        try:
            last = _get(ctx, url, _padded(host, 2000))
        except socket.gaierror as exc:
            last = repr(exc)
        if last[0] == 200:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"the new stage never served: {last!r}")
        time.sleep(2)

    got = _get(ctx, url, under)
    assert got == (200, f'{{"pads": {under_pads}}}'), (
        f"{_LIMIT - 1480} bytes of headers in {under_pads} pad lines should be served with every "
        f"line counted, got {got!r}"
    )

    got = _get(ctx, url, over)
    assert got == _REFUSAL, (
        f"{_LIMIT + 1} bytes of headers in lines of at most {_LINE} bytes gave {got!r}, "
        f"expected {_REFUSAL!r}"
    )

    # The refusal is per request: the identical smaller request is still served.
    got = _get(ctx, url, under)
    assert got == (200, f'{{"pads": {under_pads}}}'), (
        f"the request under the bound was not served after the refusal: {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
