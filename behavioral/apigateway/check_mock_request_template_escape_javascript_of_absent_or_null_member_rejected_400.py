"""mock-request-template-escape-javascript-of-absent-or-null-member-rejected-400."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mock-request-template-escape-javascript-of-absent-or-null-member-rejected-400"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

STAGE_NAME = "esc"
REFUSAL = {"refused": "note is required"}
# An empty escape of the body's note member refuses the request; any other value is echoed.
REQUEST_TEMPLATE = (
    "#set($esc = \"$util.escapeJavaScript($input.path('$.note'))\")\n"
    "#set($context.responseOverride.header.X-Note = \"<$esc>\")\n"
    '#if($esc == "")\n'
    '{"statusCode": 400}\n'
    "#else\n"
    '{"statusCode": 200}\n'
    "#end"
)


def _with_backoff(call):
    """Run ``call``; a TooManyRequests refusal is retried with a growing pause, 8 tries at most."""
    for tries_left in (7, 6, 5, 4, 3, 2, 1, 0):
        try:
            return call()
        except ClientError as err:
            if err.response["Error"]["Code"] != "TooManyRequestsException" or tries_left == 0:
                raise
            time.sleep(min(10.0, 12.0 / (tries_left + 1)))
    raise AssertionError("unreachable")


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _post(ctx, url, payload: bytes):
    """POST a JSON ``payload``; ``(status, X-Note header, body text)``, status None on no answer."""
    request = urllib.request.Request(
        url, data=payload, method="POST", headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(  # noqa: S310
            request, timeout=20, context=_ssl_context(ctx.http_verify)
        ) as answer:
            return answer.status, answer.headers.get("X-Note"), answer.read().decode("utf-8")
    except urllib.error.HTTPError as err:
        return err.code, err.headers.get("X-Note"), err.read().decode("utf-8")
    except OSError:
        return None, None, ""


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """$util.escapeJavaScript of an absent, null or empty body member renders "" in a MOCK request
    template, so a template requiring it refuses those requests with 400, while a blank string,
    a quoted string and a number (echoed in its parsed form) are served 200.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-mapping-template-reference.html
    """
    apigw = ctx.client("apigateway")
    api_id = _with_backoff(lambda: apigw.create_rest_api(
        name=ctx.unique_name("sim2real-escnull-"),
        description="sim2real escapeJavaScript of a missing member",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]

    def _remove_api() -> None:
        try:
            _with_backoff(lambda: apigw.delete_rest_api(restApiId=api_id))
        except ClientError as err:
            if err.response["Error"]["Code"] != "NotFoundException":
                raise

    ctx.on_cleanup(_remove_api)

    roots = [r["id"] for r in apigw.get_resources(restApiId=api_id)["items"] if r["path"] == "/"]
    assert len(roots) == 1, f"a new REST API should have one root resource, found {roots!r}"
    notes = _with_backoff(lambda: apigw.create_resource(
        restApiId=api_id, parentId=roots[0], pathPart="notes"))["id"]
    _with_backoff(lambda: apigw.put_method(
        restApiId=api_id, resourceId=notes, httpMethod="POST", authorizationType="NONE"))
    for code in ("200", "400"):
        _with_backoff(lambda c=code: apigw.put_method_response(
            restApiId=api_id, resourceId=notes, httpMethod="POST", statusCode=c))
    _with_backoff(lambda: apigw.put_integration(
        restApiId=api_id, resourceId=notes, httpMethod="POST", type="MOCK",
        requestTemplates={"application/json": REQUEST_TEMPLATE}))
    _with_backoff(lambda: apigw.put_integration_response(
        restApiId=api_id, resourceId=notes, httpMethod="POST", statusCode="200",
        responseTemplates={"application/json": '{"accepted": true}'}))
    _with_backoff(lambda: apigw.put_integration_response(
        restApiId=api_id, resourceId=notes, httpMethod="POST", statusCode="400",
        selectionPattern="400",
        responseTemplates={"application/json": json.dumps(REFUSAL)}))
    deployment = _with_backoff(lambda: apigw.create_deployment(restApiId=api_id))["id"]
    _with_backoff(lambda: apigw.create_stage(
        restApiId=api_id, stageName=STAGE_NAME, deploymentId=deployment,
        tags={"sim2real": CHECK}))

    url = ctx.api_url(api_id, STAGE_NAME).rstrip("/") + "/notes"

    # Positive control first: a new stage answers 403 or 404 until it serves.
    quoted = b'{"note": "it\'s \\"ok\\""}'
    stop_at = time.monotonic() + 120
    while True:
        status, echoed, text = _post(ctx, url, quoted)
        if status == 200 or time.monotonic() > stop_at:
            break
        time.sleep(2)
    assert (status, echoed) == (200, "<it\\'s \\\"ok\\\">"), (
        f"a quoted note should be served 200 with its JavaScript escape echoed, "
        f"got {status!r} {echoed!r} {text[:200]!r}"
    )
    assert json.loads(text) == {"accepted": True}, f"the 200 body was {text[:200]!r}"

    for label, payload, want in (
        ("blank string", b'{"note": " "}', "< >"),
        ("number 12.50", b'{"note": 12.50}', "<12.5>"),
    ):
        got = _post(ctx, url, payload)
        assert got[:2] == (200, want), (
            f"a {label} note should be served 200 echoing {want!r}, got {got!r}"
        )

    for label, payload in (
        ("absent", b'{"other": "x"}'),
        ("null", b'{"note": null}'),
        ("empty", b'{"note": ""}'),
    ):
        status, echoed, text = _post(ctx, url, payload)
        assert (status, echoed) == (400, "<>"), (
            f"an {label} note should escape to an empty string and be refused 400, "
            f"got {status!r} {echoed!r} {text[:200]!r}"
        )
        assert json.loads(text) == REFUSAL, (
            f"the {label} refusal should carry {REFUSAL!r}, got {text[:200]!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
