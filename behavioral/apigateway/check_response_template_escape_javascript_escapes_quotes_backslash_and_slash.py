"""response-template-escape-javascript-escapes-quotes-backslash-and-slash."""
from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "response-template-escape-javascript-escapes-quotes-backslash-and-slash"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_TEMPLATE = "raw=<$input.params('v')>|esc=<$util.escapeJavaScript($input.params('v'))>"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_rest_api(ag, api_id: str) -> None:
    """DeleteRestApi, backing off while the account's fixed delete rate is spent."""
    for attempt in range(10):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 9:
                raise
            time.sleep(min(2 * 2 ** attempt, 30))


def _tls(ctx) -> ssl.SSLContext:
    """Verify the target's certificate, against ctx.http_verify's CA bundle when it names one."""
    verify = ctx.http_verify
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _get(ctx, url: str) -> tuple[int, str]:
    """GET ``url``; the status and the body decoded as UTF-8, error statuses included."""
    try:
        with urllib.request.urlopen(urllib.request.Request(url), timeout=20, context=_tls(ctx)) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8")


def _render(ctx, base: str, value: str) -> str:
    """The template's rendering for query parameter v=``value``."""
    status, text = _get(ctx, f"{base}/esc?v={urllib.parse.quote(value, safe='')}")
    assert status == 200, f"stage answered {status} {text!r} for v={value!r}"
    return text


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$util.escapeJavaScript in a response template escapes double and single quotes, backslash,
    forward slash and control characters with JavaScript string rules, and leaves plain text as is.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    ag = ctx.client("apigateway")
    # Its own backoff paces DeleteRestApi, so the SDK makes one attempt per call.
    deleter = ctx.client("apigateway", config=Config(retries={"max_attempts": 1}))
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-escjs-"),
        description="sim2real escapeJavaScript rendering",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": "escape-javascript"},
    )["id"]
    ctx.on_cleanup(lambda: _delete_rest_api(deleter, api_id))

    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="esc")["id"]
    ag.put_method(restApiId=api_id, resourceId=res_id, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=res_id, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                           statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=res_id, httpMethod="GET",
                                statusCode="200", selectionPattern="",
                                responseTemplates={"application/json": _TEMPLATE})
    deployment_id = ag.create_deployment(restApiId=api_id)["id"]
    ag.create_stage(restApiId=api_id, stageName="esc", deploymentId=deployment_id,
                    tags={"sim2real": "escape-javascript"})
    ctx.on_cleanup(_teardown(lambda: ag.delete_stage(restApiId=api_id, stageName="esc"),
                             "NotFoundException"))
    base = ctx.api_url(api_id, "esc")

    plain = "Plain-Value_42"
    deadline = time.monotonic() + 120
    while True:
        status, text = _get(ctx, f"{base}/esc?v={plain}")
        if status == 200 or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert (status, text) == (200, f"raw=<{plain}>|esc=<{plain}>"), (
        f"plain text should render unchanged by the escape, got {status} {text!r}"
    )

    special = "a\"b\\c'd/e"
    got = _render(ctx, base, special)
    assert got == "raw=<a\"b\\c'd/e>|esc=<a\\\"b\\\\c\\'d\\/e>", (
        f"quote, backslash, apostrophe and slash rendered as {got!r}"
    )

    controls = "x\ty\nz"
    got = _render(ctx, base, controls)
    assert got == "raw=<x\ty\nz>|esc=<x\\ty\\nz>", f"tab and newline rendered as {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
