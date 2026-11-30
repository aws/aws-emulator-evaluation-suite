"""request-template-foreach-folds-a-body-array-into-the-mock-status."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "request-template-foreach-folds-a-body-array-into-the-mock-status"
GROUP = "mapping-templates"
SERVICES = ["apigateway"]

# Starts at 200 and adds every element of the "add" array; the total is the mock's status.
_FOLD_TEMPLATE = (
    "#set($total = 200)\n"
    "#foreach($step in $input.path('$.add'))\n"
    "#set($total = $total + $step.n)\n"
    "#end\n"
    '{"statusCode": $total}'
)
_STATUSES = {"200": "nothing-added", "205": "five", "207": "seven"}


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


def _post(ctx, url: str, payload: dict) -> tuple[int, str]:
    """POST ``payload`` as JSON; the status and body text, error statuses included."""
    req = urllib.request.Request(url, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20, context=_tls(ctx)) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """A #foreach in a request template visits every element of a body array once, so a fold
    over it reaches the mock integration as the selected status; an empty array runs no iteration.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/models-mappings.html
    """
    ag = ctx.client("apigateway")
    # Its own backoff paces DeleteRestApi, so the SDK makes one attempt per call.
    deleter = ctx.client("apigateway", config=Config(retries={"max_attempts": 1}))
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-foreach-fold-"),
        description="sim2real foreach fold in request template",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": "foreach-fold"},
    )["id"]
    ctx.on_cleanup(lambda: _delete_rest_api(deleter, api_id))

    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    res_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="fold")["id"]
    ag.put_method(restApiId=api_id, resourceId=res_id, httpMethod="POST", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=res_id, httpMethod="POST", type="MOCK",
                       requestTemplates={"application/json": _FOLD_TEMPLATE})
    for code, label in _STATUSES.items():
        ag.put_method_response(restApiId=api_id, resourceId=res_id, httpMethod="POST",
                               statusCode=code)
        ag.put_integration_response(restApiId=api_id, resourceId=res_id, httpMethod="POST",
                                    statusCode=code, selectionPattern="" if code == "200" else code,
                                    responseTemplates={"application/json": label})
    deployment_id = ag.create_deployment(restApiId=api_id)["id"]
    ag.create_stage(restApiId=api_id, stageName="fold", deploymentId=deployment_id,
                    tags={"sim2real": "foreach-fold"})
    ctx.on_cleanup(_teardown(lambda: ag.delete_stage(restApiId=api_id, stageName="fold"),
                             "NotFoundException"))
    url = f"{ctx.api_url(api_id, 'fold')}/fold"

    deadline = time.monotonic() + 120
    while True:
        got = _post(ctx, url, {"add": [{"n": 3}, {"n": 4}]})
        if got[0] in (200, 205, 207) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert got == (207, "seven"), f"two elements 3 and 4 should fold to status 207: {got!r}"

    got = _post(ctx, url, {"add": [{"n": 1}, {"n": 1}, {"n": 2}, {"n": 1}]})
    assert got == (205, "five"), f"four elements summing to 5 should give status 205: {got!r}"

    got = _post(ctx, url, {"add": []})
    assert got == (200, "nothing-added"), f"an empty array should leave the status at 200: {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
