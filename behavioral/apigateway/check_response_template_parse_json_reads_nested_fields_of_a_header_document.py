"""response-template-parse-json-reads-nested-fields-of-a-header-document."""
from __future__ import annotations

import json
import secrets
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-template-parse-json-reads-nested-fields-of-a-header-document"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_DOC_HEADER = "x-order-doc"
_RESPONSE_TEMPLATE = (
    "#set($order = $util.parseJson($input.params('x-order-doc')).order)\n"
    '{"sku": "$order.sku", "middle": $order.lines[1], "lineCount": $order.lines.size(),'
    ' "flag": $order.rush,'
    " \"verbatim\": \"$util.escapeJavaScript($input.params('x-order-doc'))\"}"
)


def _gone_ok(delete, *missing: str):
    """Cleanup that tolerates only the named not-found codes; any other failure propagates."""

    def go() -> None:
        try:
            delete()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return go


def _paced(call, attempts: int = 8):
    """Run call(), backing off only on the control plane's TooManyRequestsException."""
    for n in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or n == attempts - 1:
                raise
            time.sleep(min(8.0, 0.5 * 2**n))
    raise AssertionError("unreachable")


def _signing_keys(ctx):
    """The run's own key pair, read from the environment the context hands subprocesses."""
    env = ctx.subprocess_env()
    akid, secret = env.get("AWS_ACCESS_KEY_ID"), env.get("AWS_SECRET_ACCESS_KEY")
    assert akid and secret, "the context offered no access key pair to sign stage requests with"
    return akid, secret, env.get("AWS_SESSION_TOKEN")


def _tls(ctx) -> ssl.SSLContext:
    """Verify the target's certificate, against ctx.http_verify's CA bundle when it names one."""
    verify = ctx.http_verify
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _signed_post(ctx, url: str, headers: dict[str, str]):
    """POST an empty JSON body to url with SigV4 for execute-api; returns (status, text)."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    akid, secret, token = _signing_keys(ctx)
    request = AWSRequest(method="POST", url=url, data=b"{}",
                         headers={"Content-Type": "application/json", **headers})
    SigV4Auth(Credentials(akid, secret, token), "execute-api", ctx.region).add_auth(request)
    wire = urllib.request.Request(url, data=b"{}", method="POST",
                                  headers=dict(request.headers.items()))
    try:
        with urllib.request.urlopen(wire, timeout=20, context=_tls(ctx)) as reply:  # noqa: S310 - https stage URL
            return reply.status, reply.read().decode("utf-8", errors="replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", errors="replace")
    except (urllib.error.URLError, OSError) as exc:
        return None, repr(exc)


def _until_served(ctx, url: str, headers: dict[str, str], budget_s: float = 180.0) -> str:
    """Re-send until the new stage answers 200, then return that body; raise at the deadline."""
    deadline = time.monotonic() + budget_s
    while True:
        status, text = _signed_post(ctx, url, headers)
        if status == 200:
            return text
        if time.monotonic() > deadline:
            raise AssertionError(
                f"stage POST {url} never answered 200 within {budget_s}s; last was {status!r} "
                f"with {text[:300]!r}"
            )
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$util.parseJson in an integration response template turns a stringified JSON header into
    an object whose nested string, array element, array size and boolean the stage renders.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    ag = ctx.client("apigateway")

    api_id = _paced(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-parsejson-"),
        description="sim2real parseJson response template",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(_gone_ok(lambda: _paced(lambda: ag.delete_rest_api(restApiId=api_id)),
                            "NotFoundException"))

    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    leaf = _paced(lambda: ag.create_resource(restApiId=api_id, parentId=root,
                                             pathPart="orders"))["id"]
    _paced(lambda: ag.put_method(
        restApiId=api_id, resourceId=leaf, httpMethod="POST", authorizationType="AWS_IAM",
        requestParameters={f"method.request.header.{_DOC_HEADER}": False}))
    _paced(lambda: ag.put_integration(
        restApiId=api_id, resourceId=leaf, httpMethod="POST", type="MOCK",
        passthroughBehavior="NEVER", requestTemplates={"application/json": '{"statusCode": 200}'}))
    _paced(lambda: ag.put_method_response(
        restApiId=api_id, resourceId=leaf, httpMethod="POST", statusCode="200"))
    _paced(lambda: ag.put_integration_response(
        restApiId=api_id, resourceId=leaf, httpMethod="POST", statusCode="200",
        selectionPattern="", responseTemplates={"application/json": _RESPONSE_TEMPLATE}))

    stored = ag.get_integration_response(
        restApiId=api_id, resourceId=leaf, httpMethod="POST", statusCode="200")
    assert stored["responseTemplates"]["application/json"] == _RESPONSE_TEMPLATE, (
        f"the integration response kept a different template: {stored.get('responseTemplates')!r}"
    )

    stage = "p" + secrets.token_hex(4)
    _paced(lambda: ag.create_deployment(restApiId=api_id, stageName=stage))

    sku = "sku-" + secrets.token_hex(3)
    lines = [secrets.randbelow(900) + 100 for _ in range(4)]
    doc = json.dumps({"order": {"sku": sku, "lines": lines, "rush": True}}, separators=(",", ":"))
    url = f"{ctx.rest_api_url(api_id, stage)}/orders"
    text = _until_served(ctx, url, {_DOC_HEADER: doc})
    try:
        rendered = json.loads(text)
    except ValueError as exc:
        raise AssertionError(f"the rendered template is not JSON: {text[:400]!r}") from exc

    assert rendered.get("verbatim") == doc, (
        f"control: the unparsed header copy must equal the document sent, {doc!r}; got "
        f"{rendered.get('verbatim')!r}"
    )
    assert rendered.get("sku") == sku, (
        f"parseJson(...).order.sku should render {sku!r}; the stage answered {text[:400]!r}"
    )
    assert rendered.get("middle") == lines[1], (
        f"order.lines[1] should render {lines[1]!r}; the stage answered {text[:400]!r}"
    )
    assert rendered.get("lineCount") == len(lines), (
        f"order.lines.size() should render {len(lines)!r}; the stage answered {text[:400]!r}"
    )
    assert rendered.get("flag") is True, (
        f"order.rush should render the boolean true; the stage answered {text[:400]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
