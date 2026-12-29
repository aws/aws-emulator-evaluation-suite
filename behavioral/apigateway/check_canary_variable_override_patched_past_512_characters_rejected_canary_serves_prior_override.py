"""canary-variable-override-patched-past-512-characters-rejected-canary-serves-prior-override."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "canary-variable-override-patched-past-512-characters-rejected-canary-serves-prior-override"
GROUP = "limits"
SERVICES = ["apigateway"]

_LIMIT = 512
_KEY = "blob"


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_api(apigw, api_id: str) -> None:
    """DeleteRestApi, backing off while the per-account delete rate refuses it; a gone API is done."""
    for attempt in range(8):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 7:
                raise
        time.sleep(min(30.0, 4.0 * 2 ** attempt))  # poll-interval: DeleteRestApi is rate-limited per account


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _filled(seed: str, length: int) -> str:
    """A value of exactly ``length`` characters from the stage-variable charset."""
    alphabet = "".join(c for c in seed.lower() if c.isalnum()) or "z"
    return (alphabet * (length // len(alphabet) + 1))[:length]


def _get(url: str, verify) -> tuple[int | None, str]:
    req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=15, context=_ssl_context(verify)) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError):
        return None, ""


def _served_value(ctx, url: str, want: str) -> str:
    """Poll the stage until it answers 200 carrying ``want``; return the rendered value."""
    left = ctx.time_left()
    left = 240.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(120.0, left - 60.0))
    last = (None, "")
    while True:
        status, body = _get(url, ctx.http_verify)
        last = (status, body)
        if status == 200:
            got = json.loads(body).get("v")
            if got == want:
                return got
        if time.monotonic() > deadline:
            raise AssertionError(
                f"stage never served the {len(want)}-character value; last answer "
                f"status={last[0]!r} body={last[1][:200]!r}"
            )
        time.sleep(2)


@tags(
    "axis:rejection",
    "cap:c3",
    "concern:data-plane",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:control",
    "plane:data",
)
def run(ctx) -> None:
    """UpdateStage refuses a canary stageVariableOverrides value one character past 512 with
    BadRequestException; the canary keeps its override and still renders it at 100% traffic,
    while another 512-character override is accepted and served.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-execution-service-limits-table.html
    """
    apigw = ctx.client("apigateway")
    api = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-canlen-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )
    api_id = api["id"]
    ctx.on_cleanup(lambda a=api_id: _delete_api(apigw, a))
    root = api["rootResourceId"]

    apigw.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    apigw.put_integration(
        restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    apigw.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200")
    apigw.put_integration_response(
        restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": '{"v": "$stageVariables.' + _KEY + '"}'},
    )
    deployment = apigw.create_deployment(restApiId=api_id, description="base")["id"]

    stage = ctx.unique_name("cv").replace("-", "_")
    apigw.create_stage(
        restApiId=api_id, stageName=stage, deploymentId=deployment, variables={_KEY: "base"}
    )
    ctx.on_cleanup(_teardown(
        lambda a=api_id, s=stage: apigw.delete_stage(restApiId=a, stageName=s), "NotFoundException"
    ))
    first = _filled(stage, _LIMIT)
    apigw.create_deployment(
        restApiId=api_id, stageName=stage, description="canary",
        canarySettings={"percentTraffic": 100.0, "stageVariableOverrides": {_KEY: first}},
    )
    url = ctx.api_url(api_id, stage)
    assert _served_value(ctx, url, first) == first

    path = f"/canarySettings/stageVariableOverrides/{_KEY}"
    over = _filled(stage[::-1], _LIMIT + 1)
    got = _refusal(lambda: apigw.update_stage(
        restApiId=api_id, stageName=stage,
        patchOperations=[{"op": "replace", "path": path, "value": over}],
    ))
    want = (
        "BadRequestException",
        f"The stage variable value of key '{_KEY}' is too long.  The maximum length is {_LIMIT}.",
    )
    assert got == want, f"a {_LIMIT + 1}-character override answered {got!r}, expected {want!r}"

    held = apigw.get_stage(restApiId=api_id, stageName=stage)
    overrides = held.get("canarySettings", {}).get("stageVariableOverrides", {})
    assert overrides == {_KEY: first} and held.get("variables") == {_KEY: "base"}, (
        f"after the refused patch the override lengths are "
        f"{ {k: len(v) for k, v in overrides.items()}!r} and the base variables "
        f"{held.get('variables')!r}"
    )
    status, body = _get(url, ctx.http_verify)
    assert status == 200 and json.loads(body).get("v") == first, (
        f"after the refused patch the canary answered status={status!r} body={body[:200]!r}, "
        f"expected its {_LIMIT}-character override"
    )

    second = _filled(stage[::-1], _LIMIT)
    assert second != first, "the replacement override must differ from the original"
    updated = apigw.update_stage(
        restApiId=api_id, stageName=stage,
        patchOperations=[{"op": "replace", "path": path, "value": second}],
    )
    echoed = updated.get("canarySettings", {}).get("stageVariableOverrides", {})
    assert echoed == {_KEY: second}, (
        f"UpdateStage at exactly {_LIMIT} characters echoed override lengths "
        f"{ {k: len(v) for k, v in echoed.items()}!r}"
    )
    assert _served_value(ctx, url, second) == second

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
