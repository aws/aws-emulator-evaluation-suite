"""mock-when-no-templates-rejects-an-unmapped-content-type."""
from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.request

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "mock-when-no-templates-rejects-an-unmapped-content-type"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

# A text/plain body a mock integration could read as its own status selection if passed through.
_PASSTHROUGH_BODY = b'{"statusCode": 201}'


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
    """A TLS context that verifies the target's certificate against ctx.http_verify's CA bundle when it names one."""
    verify = ctx.http_verify
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _post(ctx, url: str, content_type: str, body: bytes) -> tuple[int, str]:
    """POST ``body`` with ``content_type``; the status and body text, error statuses included."""
    req = urllib.request.Request(url, data=body, method="POST",
                                 headers={"Content-Type": content_type})
    try:
        with urllib.request.urlopen(req, timeout=20, context=_tls(ctx)) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


def _mock(ag, api_id: str, resource_id: str, passthrough: str) -> None:
    """A POST mock with one application/json template and the given passthrough behavior."""
    ag.put_method(restApiId=api_id, resourceId=resource_id, httpMethod="POST",
                  authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=resource_id, httpMethod="POST", type="MOCK",
                       passthroughBehavior=passthrough,
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    for code, label in (("200", "json-template"), ("201", "passed-through")):
        ag.put_method_response(restApiId=api_id, resourceId=resource_id, httpMethod="POST",
                               statusCode=code)
        ag.put_integration_response(restApiId=api_id, resourceId=resource_id, httpMethod="POST",
                                    statusCode=code, selectionPattern="" if code == "200" else code,
                                    responseTemplates={"application/json": label})


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:endpoint",
      "plane:data")
def run(ctx) -> None:
    """With WHEN_NO_TEMPLATES and a template defined, a request whose content type has no template
    is refused with 415 before the mock runs; WHEN_NO_MATCH passes the same request through.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integration-passthrough-behaviors.html
    """
    ag = ctx.client("apigateway")
    # Its own backoff paces DeleteRestApi, so the SDK makes one attempt per call.
    deleter = ctx.client("apigateway", config=Config(retries={"max_attempts": 1}))
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-passthrough-"),
        description="sim2real passthrough behaviors on mock",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": "mock-passthrough"},
    )["id"]
    ctx.on_cleanup(lambda: _delete_rest_api(deleter, api_id))

    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    strict_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="strict")["id"]
    lenient_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="lenient")["id"]
    _mock(ag, api_id, strict_id, "WHEN_NO_TEMPLATES")
    _mock(ag, api_id, lenient_id, "WHEN_NO_MATCH")
    deployment_id = ag.create_deployment(restApiId=api_id)["id"]
    ag.create_stage(restApiId=api_id, stageName="pt", deploymentId=deployment_id,
                    tags={"sim2real": "mock-passthrough"})
    ctx.on_cleanup(_teardown(lambda: ag.delete_stage(restApiId=api_id, stageName="pt"),
                             "NotFoundException"))
    base = ctx.api_url(api_id, "pt")

    deadline = time.monotonic() + 120
    while True:
        got = _post(ctx, f"{base}/strict", "application/json", b"{}")
        if got[0] == 200 or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert got == (200, "json-template"), f"the mapped content type answered {got!r}"

    got = _post(ctx, f"{base}/strict", "text/plain", _PASSTHROUGH_BODY)
    assert got == (415, '{"message": "Unsupported Media Type"}'), (
        f"an unmapped content type under WHEN_NO_TEMPLATES answered {got!r}"
    )

    got = _post(ctx, f"{base}/lenient", "text/plain", _PASSTHROUGH_BODY)
    assert got == (201, "passed-through"), (
        f"the same request under WHEN_NO_MATCH should reach the mock as passed through: {got!r}"
    )

    got = _post(ctx, f"{base}/strict", "application/json", b"{}")
    assert got == (200, "json-template"), f"the mapped content type after the refusal: {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
