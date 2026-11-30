"""request-template-input-params-prefers-path-then-query-then-header."""
from __future__ import annotations

import json
import secrets
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-template-input-params-prefers-path-then-query-then-header"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

# The mock answers with whatever status the request template renders from the one name 'pick'.
_REQUEST_TEMPLATE = "{\"statusCode\": $input.params('pick')}"
_STATUSES = ("201", "202", "203")
_ECHO_TEMPLATE = (
    "{\"path\": \"$input.params().path.get('pick')\","
    " \"query\": \"$input.params().querystring.get('pick')\","
    " \"header\": \"$input.params().header.get('pick')\"}"
)


def _drop(delete, *absent_codes: str):
    """Teardown raising on anything but the resource's own not-found codes."""

    def undo() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in absent_codes:
                return
            raise

    return undo


def _calm(call, tries: int = 8):
    """call(), retried with backoff only while the control plane throttles it."""
    for i in range(tries):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or i + 1 == tries:
                raise
            time.sleep(min(8.0, 0.5 * 2**i))
    raise AssertionError("unreachable")


def _wire_method(ag, api_id: str, resource_id: str, params: dict[str, bool]) -> None:
    """GET answered by MOCK; each candidate status has its own response echoing the three sources."""
    _calm(lambda: ag.put_method(
        restApiId=api_id, resourceId=resource_id, httpMethod="GET",
        authorizationType="AWS_IAM", requestParameters=params))
    _calm(lambda: ag.put_integration(
        restApiId=api_id, resourceId=resource_id, httpMethod="GET", type="MOCK",
        passthroughBehavior="NEVER", requestTemplates={"application/json": _REQUEST_TEMPLATE}))
    for status in _STATUSES:
        _calm(lambda s=status: ag.put_method_response(
            restApiId=api_id, resourceId=resource_id, httpMethod="GET", statusCode=s))
        _calm(lambda s=status: ag.put_integration_response(
            restApiId=api_id, resourceId=resource_id, httpMethod="GET", statusCode=s,
            selectionPattern=s, responseTemplates={"application/json": _ECHO_TEMPLATE}))


def _tls(ctx) -> ssl.SSLContext:
    """Verify the target's certificate, against ctx.http_verify's CA bundle when it names one."""
    verify = ctx.http_verify
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _signed_get(ctx, url: str, headers: dict[str, str]):
    """GET url signed with SigV4 for execute-api; returns (status, text) or (None, error repr)."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    env = ctx.subprocess_env()
    akid, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert akid and secret, "no key pair was available from the context to sign with"
    signed = AWSRequest(method="GET", url=url, headers=dict(headers))
    SigV4Auth(Credentials(akid, secret, env.get("AWS_SESSION_TOKEN")), "execute-api",
              ctx.region).add_auth(signed)
    try:
        with urllib.request.urlopen(  # noqa: S310 - https stage URL
            urllib.request.Request(url, method="GET", headers=dict(signed.headers.items())),
            timeout=20, context=_tls(ctx),
        ) as reply:
            return reply.status, reply.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")
    except (urllib.error.URLError, OSError) as exc:
        return None, repr(exc)


def _first_mapped(ctx, url: str, headers: dict[str, str], budget_s: float = 180.0):
    """Poll until the fresh stage answers one of the mapped statuses; raise at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        status, text = _signed_get(ctx, url, headers)
        if status is not None and str(status) in _STATUSES:
            return status, text
        if time.monotonic() > deadline:
            raise AssertionError(
                f"GET {url} never reached a mapped status in {budget_s}s; last {status!r} "
                f"{text[:300]!r}"
            )
        time.sleep(2.0)


def _echo(text: str) -> dict:
    try:
        return json.loads(text)
    except ValueError as exc:
        raise AssertionError(f"the mapped response is not JSON: {text[:300]!r}") from exc


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$input.params(x) in a request template resolves a name present in the path, the query
    string and a header from the path first, then the query string, and only then the header.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    ag = ctx.client("apigateway")
    api_id = _calm(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-inparams-"),
        description="sim2real input.params precedence",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_drop(lambda: _calm(lambda: ag.delete_rest_api(restApiId=api_id)),
                         "NotFoundException"))

    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    flat = _calm(lambda: ag.create_resource(restApiId=api_id, parentId=root,
                                            pathPart="flat"))["id"]
    # Undeclared query strings and headers still reach the template; a method may declare one
    # name in only one source.
    _wire_method(ag, api_id, flat, {})
    holder = _calm(lambda: ag.create_resource(restApiId=api_id, parentId=root,
                                              pathPart="slot"))["id"]
    slot = _calm(lambda: ag.create_resource(restApiId=api_id, parentId=holder,
                                            pathPart="{pick}"))["id"]
    _wire_method(ag, api_id, slot, {"method.request.path.pick": True})

    stage = "q" + secrets.token_hex(4)
    _calm(lambda: ag.create_deployment(restApiId=api_id, stageName=stage))
    base = ctx.rest_api_url(api_id, stage)

    # Header alone: the only source, so it is what the template reads.
    status, text = _first_mapped(ctx, f"{base}/flat", {"pick": "203"})
    assert status == 203, f"a header-only 'pick' of 203 drove status {status!r}: {text[:300]!r}"
    assert _echo(text) == {"path": "", "query": "", "header": "203"}, (
        f"control: the three sources as the template saw them were {text[:300]!r}"
    )

    # Query string and header: the query string wins.
    status, text = _first_mapped(ctx, f"{base}/flat?pick=202", {"pick": "203"})
    assert status == 202, (
        f"with query pick=202 and header pick=203 the template read {status!r}, expected 202: "
        f"{text[:300]!r}"
    )
    assert _echo(text) == {"path": "", "query": "202", "header": "203"}, (
        f"both the query string and the header must still reach the template: {text[:300]!r}"
    )

    # Path, query string and header: the path wins.
    status, text = _first_mapped(ctx, f"{base}/slot/201?pick=202", {"pick": "203"})
    assert status == 201, (
        f"with path 201, query 202 and header 203 the template read {status!r}, expected 201: "
        f"{text[:300]!r}"
    )
    assert _echo(text) == {"path": "201", "query": "202", "header": "203"}, (
        f"all three sources must reach the template: {text[:300]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
