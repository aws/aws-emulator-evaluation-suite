"""update-integration-unknown-passthrough-behavior-rejected-lowercase-accepted."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-integration-unknown-passthrough-behavior-rejected-lowercase-accepted"
GROUP = "passthrough"
SERVICES = ["apigateway"]

_STAGE = "v1"
_ID = re.compile(r"[a-z0-9]{10}")
_CHILD_ID = re.compile(r"[a-z0-9]{6,10}")


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _send(url, body, verify):
    """(status, text) of a text/plain PUT; status None when nothing answered."""
    req = urllib.request.Request(url, data=body.encode(), method="PUT",
                                 headers={"Content-Type": "text/plain"})
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ssl_context(verify)) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()
    except (OSError, ValueError):
        return None, None


def _served(ctx, url, body, want, budget_s=120.0):
    """PUT until the stage answers ``want``, retrying a stage that is not serving yet."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(budget_s, left - 90.0))
    history = []
    while True:
        status, text = _send(url, body, ctx.http_verify)
        history.append(status)
        if status == want:
            return text
        if time.monotonic() > deadline:
            raise AssertionError(f"wanted {want}, the stage answered {history[-5:]!r}: {text!r}")
        time.sleep(2)


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {result!r}")


def _remove_api(ag, api_id):
    """DeleteRestApi, backing off a bounded number of times on the account's delete rate."""
    for attempt in range(8):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(min(30, 5 * (attempt + 1)))


def _patch(ag, api_id, res_id, value):
    return ag.update_integration(
        restApiId=api_id, resourceId=res_id, httpMethod="PUT",
        patchOperations=[{"op": "replace", "path": "/passthroughBehavior", "value": value}])


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """UpdateIntegration refuses an unknown passthroughBehavior with BadRequestException and the stage
    keeps answering 415 under NEVER; the lowercase when_no_match is stored as WHEN_NO_MATCH and served.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/integration-passthrough-behaviors.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-ptcase-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda a=api_id: _remove_api(ag, a))
    assert _ID.fullmatch(api_id), f"CreateRestApi answered id {api_id!r}"

    root_id = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    assert _ID.fullmatch(root_id), f"GetResources lists the root resource id {root_id!r}"
    res_id = ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="ingest")["id"]
    assert _CHILD_ID.fullmatch(res_id), f"CreateResource answered id {res_id!r}"
    ag.put_method(restApiId=api_id, resourceId=res_id, httpMethod="PUT", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=res_id, httpMethod="PUT", type="MOCK",
                       passthroughBehavior="NEVER",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=res_id, httpMethod="PUT", statusCode="200")
    ag.put_integration_response(
        restApiId=api_id, resourceId=res_id, httpMethod="PUT", statusCode="200",
        responseTemplates={"application/json": '{"accepted": true}'})
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    url = ctx.api_url(api_id, _STAGE) + "/ingest"
    body = json.dumps({"statusCode": 200})

    # Under NEVER the unmapped text/plain body is refused before the mock runs.
    first = _served(ctx, url, body, 415)
    assert json.loads(first) == {"message": "Unsupported Media Type"}, f"NEVER answered {first!r}"

    got = _refusal(lambda: _patch(ag, api_id, res_id, "WHEN_UNMATCHED"))
    want = ("BadRequestException",
            "Invalid PassthroughBehavior specified. Valid options are "
            "WHEN_NO_MATCH,NEVER,WHEN_NO_TEMPLATES")
    assert got == want, f"an unknown passthroughBehavior answered {got!r}, expected {want!r}"

    kept = ag.get_integration(restApiId=api_id, resourceId=res_id, httpMethod="PUT")
    assert kept.get("passthroughBehavior") == "NEVER", (
        f"after the refused patch the integration reads {kept.get('passthroughBehavior')!r}")
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    still = _served(ctx, url, body, 415, budget_s=30.0)
    assert json.loads(still) == {"message": "Unsupported Media Type"}, (
        f"a redeploy after the refused patch answered {still!r}")

    # A known value in lower case is accepted and stored in the enum's own spelling.
    updated = _patch(ag, api_id, res_id, "when_no_match")
    assert updated.get("passthroughBehavior") == "WHEN_NO_MATCH", (
        f"UpdateIntegration answered passthroughBehavior {updated.get('passthroughBehavior')!r}")
    stored = ag.get_integration(restApiId=api_id, resourceId=res_id, httpMethod="PUT")
    assert stored.get("passthroughBehavior") == "WHEN_NO_MATCH", (
        f"GetIntegration after the lowercase patch reads {stored.get('passthroughBehavior')!r}")
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    served = _served(ctx, url, body, 200)
    assert json.loads(served) == {"accepted": True}, f"WHEN_NO_MATCH served {served!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
