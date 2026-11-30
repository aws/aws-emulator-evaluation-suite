"""request-template-foreach-stops-after-one-thousand-iterations."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-template-foreach-stops-after-one-thousand-iterations"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

# Counts the loop's iterations; 790 below the count is the status, so 999 -> 209, 1000 -> 210.
_COUNT_TEMPLATE = (
    "#set($seen = 0)\n"
    "#foreach($item in $input.path('$.items'))\n"
    "#set($seen = $seen + 1)\n"
    "#end\n"
    "#set($code = $seen - 790)\n"
    '{"statusCode": $code}'
)
_STATUSES = {"200": "out-of-range", "209": "ran-999", "210": "ran-1000", "211": "ran-1001"}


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


def _post_items(ctx, url: str, count: int) -> tuple[int, str]:
    """POST an ``items`` array of ``count`` integers; the status and body text."""
    payload = json.dumps({"items": list(range(count))}).encode()
    req = urllib.request.Request(url, data=payload, method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20, context=_tls(ctx)) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A #foreach in a mapping template runs at most 1000 iterations: arrays of 999 and 1000
    elements are visited in full, and a 1001-element array is visited only 1000 times.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-execution-service-limits-table.html
    """
    ag = ctx.client("apigateway")
    # Its own backoff paces DeleteRestApi, so the SDK makes one attempt per call.
    deleter = ctx.client("apigateway", config=Config(retries={"max_attempts": 1}))
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-foreach-cap-"),
        description="sim2real foreach iteration cap",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": "foreach-iteration-cap"},
    )["id"]
    ctx.on_cleanup(lambda: _delete_rest_api(deleter, api_id))

    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="count")["id"]
    ag.put_method(restApiId=api_id, resourceId=res_id, httpMethod="POST", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=res_id, httpMethod="POST", type="MOCK",
                       requestTemplates={"application/json": _COUNT_TEMPLATE})
    for code, label in _STATUSES.items():
        ag.put_method_response(restApiId=api_id, resourceId=res_id, httpMethod="POST",
                               statusCode=code)
        ag.put_integration_response(restApiId=api_id, resourceId=res_id, httpMethod="POST",
                                    statusCode=code, selectionPattern="" if code == "200" else code,
                                    responseTemplates={"application/json": label})
    deployment_id = ag.create_deployment(restApiId=api_id)["id"]
    ag.create_stage(restApiId=api_id, stageName="cap", deploymentId=deployment_id,
                    tags={"sim2real": "foreach-iteration-cap"})
    ctx.on_cleanup(_teardown(lambda: ag.delete_stage(restApiId=api_id, stageName="cap"),
                             "NotFoundException"))
    url = f"{ctx.api_url(api_id, 'cap')}/count"

    deadline = time.monotonic() + 120
    while True:
        got = _post_items(ctx, url, 999)
        if got[0] in (200, 209, 210, 211) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert got == (209, "ran-999"), f"999 elements should run 999 iterations: {got!r}"

    got = _post_items(ctx, url, 1000)
    assert got == (210, "ran-1000"), f"1000 elements should run 1000 iterations: {got!r}"

    got = _post_items(ctx, url, 1001)
    assert got == (210, "ran-1000"), f"1001 elements should stop at 1000 iterations: {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
