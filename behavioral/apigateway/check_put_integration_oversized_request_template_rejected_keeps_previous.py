"""put-integration-oversized-request-template-rejected-keeps-previous."""
from __future__ import annotations

import ssl
import time
import urllib.error
import urllib.request

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-integration-oversized-request-template-rejected-keeps-previous"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

_TOO_LARGE = (
    "The resource being saved is too large. Consider reducing the number of modeled parameters, "
    "the number of response mappings, or perhaps the size of your VTL templates if used."
)


def _template(status: int, total_bytes: int) -> str:
    """A template selecting ``status``, padded with a VTL line comment to ``total_bytes``."""
    head = f'{{"statusCode": {status}}}\n## '
    return head + "p" * (total_bytes - len(head))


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _tls(ctx) -> ssl.SSLContext:
    """A TLS context that verifies the target's certificate against ctx.http_verify's CA bundle when it names one."""
    verify = ctx.http_verify
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _post(ctx, url: str) -> tuple[int, str]:
    """POST an empty JSON object; the status and body text, error statuses included."""
    req = urllib.request.Request(url, data=b"{}", method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20, context=_tls(ctx)) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """PutIntegration refuses an oversized request mapping template (one byte past 300 KB) as too
    large and keeps the integration's previous template, while a 100 KB template is saved and
    served by the deployed stage.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-execution-service-limits-table.html
    """
    ag = ctx.client("apigateway")
    # Its own backoff paces DeleteRestApi, so the SDK makes one attempt per call.
    deleter = ctx.client("apigateway", config=Config(retries={"max_attempts": 1}))
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-tpl-size-"),
        description="sim2real mapping template size",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": "template-size"},
    )["id"]
    ctx.on_cleanup(lambda: _delete_rest_api(deleter, api_id))

    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="sized")["id"]
    ag.put_method(restApiId=api_id, resourceId=res_id, httpMethod="POST", authorizationType="NONE")
    small = '{"statusCode": 200}'
    ag.put_integration(restApiId=api_id, resourceId=res_id, httpMethod="POST", type="MOCK",
                       requestTemplates={"application/json": small})

    # Well past where refusal starts; the exact boundary is not asserted.
    oversized = _template(202, 300 * 1024 + 1)
    got = _refusal(lambda: ag.put_integration(
        restApiId=api_id, resourceId=res_id, httpMethod="POST", type="MOCK",
        requestTemplates={"application/json": oversized},
    ))
    assert got == ("BadRequestException", _TOO_LARGE), f"oversized template answered {got!r}"

    kept = ag.get_integration(restApiId=api_id, resourceId=res_id, httpMethod="POST")
    assert kept["requestTemplates"] == {"application/json": small}, (
        f"the refused put changed the stored templates to {len(str(kept['requestTemplates']))} chars"
    )

    under = _template(201, 100 * 1024)
    ag.put_integration(restApiId=api_id, resourceId=res_id, httpMethod="POST", type="MOCK",
                       requestTemplates={"application/json": under})
    stored = ag.get_integration(restApiId=api_id, resourceId=res_id, httpMethod="POST")
    assert stored["requestTemplates"]["application/json"] == under, (
        f"a 100 KB template was stored as {len(stored['requestTemplates']['application/json'])} chars"
    )

    for code, label in (("200", "small-template"), ("201", "large-template")):
        ag.put_method_response(restApiId=api_id, resourceId=res_id, httpMethod="POST",
                               statusCode=code)
        ag.put_integration_response(restApiId=api_id, resourceId=res_id, httpMethod="POST",
                                    statusCode=code, selectionPattern="" if code == "200" else code,
                                    responseTemplates={"application/json": label})
    deployment_id = ag.create_deployment(restApiId=api_id)["id"]
    ag.create_stage(restApiId=api_id, stageName="sized", deploymentId=deployment_id,
                    tags={"sim2real": "template-size"})
    ctx.on_cleanup(_teardown(lambda: ag.delete_stage(restApiId=api_id, stageName="sized"),
                             "NotFoundException"))
    url = f"{ctx.api_url(api_id, 'sized')}/sized"
    deadline = time.monotonic() + 120
    while True:
        served = _post(ctx, url)
        if served[0] in (200, 201) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert served == (201, "large-template"), f"the stage served {served!r} for the 100 KB template"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
