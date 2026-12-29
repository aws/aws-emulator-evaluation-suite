"""create-deployment-stage-variable-value-past-512-characters-rejected-leaves-a-stageless-deployment."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-deployment-stage-variable-value-past-512-characters-rejected-leaves-a-stageless-deployment"
GROUP = "limits"
SERVICES = ["apigateway"]

_LIMIT = 512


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
    """A value of exactly ``length`` characters drawn from the stage-variable charset."""
    alphabet = "".join(c for c in seed.lower() if c.isalnum()) or "q"
    return (alphabet * (length // len(alphabet) + 1))[:length]


def _deployment_ids(apigw, api_id: str) -> set[str]:
    pages = apigw.get_paginator("get_deployments").paginate(restApiId=api_id)
    return {d["id"] for page in pages for d in page.get("items", [])}


def _settled_ids(ctx, apigw, api_id: str, count: int) -> set[str]:
    """GetDeployments ids, re-read until ``count`` are listed or the bounded wait ends."""
    left = ctx.time_left()
    left = 240.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(30.0, left - 60.0))
    while True:
        ids = _deployment_ids(apigw, api_id)
        if len(ids) >= count or time.monotonic() > deadline:
            return ids
        time.sleep(2)


def _http_get(url: str, verify) -> tuple[int | None, str]:
    req = urllib.request.Request(url, headers={"Accept": "application/json"}, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=15, context=_ssl_context(verify)) as resp:
            return resp.status, resp.read().decode("utf-8")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except (urllib.error.URLError, OSError):
        return None, ""


def _await_body(ctx, url: str, want: dict) -> None:
    """Poll the new stage until it answers 200 with exactly ``want``."""
    left = ctx.time_left()
    left = 240.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(120.0, left - 60.0))
    while True:
        status, body = _http_get(url, ctx.http_verify)
        if status == 200 and json.loads(body) == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"stage never served the {len(want)}-key body it was deployed with; last status={status!r} body={body[:200]!r}"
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
    """CreateDeployment naming a new stage with a 513-character variable value is refused with
    BadRequestException: no stage is created, yet the deployment is kept stageless, and a stage
    bound to it later with a 512-character value serves it whole.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-execution-service-limits-table.html
    """
    apigw = ctx.client("apigateway")
    api = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-deplen-"),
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
        responseTemplates={
            "application/json": '{"body": "$stageVariables.body"}'
        },
    )

    good_stage = ctx.unique_name("lg").replace("-", "_")
    at_limit = _filled(good_stage, _LIMIT)
    accepted = apigw.create_deployment(
        restApiId=api_id, stageName=good_stage, variables={"body": at_limit},
        description="at the limit",
    )
    ctx.on_cleanup(_teardown(
        lambda a=api_id, s=good_stage: apigw.delete_stage(restApiId=a, stageName=s),
        "NotFoundException",
    ))
    assert isinstance(accepted.get("id"), str) and accepted["id"].isalnum(), (
        f"CreateDeployment with a {_LIMIT}-character value returned id {accepted.get('id')!r}"
    )
    stored = apigw.get_stage(restApiId=api_id, stageName=good_stage)
    assert stored.get("variables") == {"body": at_limit} and stored.get("deploymentId") == accepted["id"], (
        f"the deployed stage holds value lengths "
        f"{ {k: len(v) for k, v in stored.get('variables', {}).items()}!r}, deployment "
        f"matching={stored.get('deploymentId') == accepted['id']!r}"
    )
    _await_body(ctx, ctx.api_url(api_id, good_stage), {"body": at_limit})

    before = _deployment_ids(apigw, api_id)
    assert before == {accepted["id"]}, f"GetDeployments lists {len(before)} deployments, expected 1"

    bad_stage = ctx.unique_name("lb").replace("-", "_")
    ctx.on_cleanup(_teardown(
        lambda a=api_id, s=bad_stage: apigw.delete_stage(restApiId=a, stageName=s),
        "NotFoundException",
    ))
    got = _refusal(lambda: apigw.create_deployment(
        restApiId=api_id, stageName=bad_stage, variables={"body": _filled(bad_stage, _LIMIT + 1)},
        description="past the limit",
    ))
    want = (
        "BadRequestException",
        f"The stage variable value of key 'body' is too long.  The maximum length is {_LIMIT}.",
    )
    assert got == want, (
        f"CreateDeployment with a {_LIMIT + 1}-character value answered {got!r}, expected {want!r}"
    )

    missing = _refusal(lambda: apigw.get_stage(restApiId=api_id, stageName=bad_stage))
    assert missing == ("NotFoundException", "Invalid stage identifier specified"), (
        f"the refused deployment's stage read back as {missing!r}"
    )
    after = _settled_ids(ctx, apigw, api_id, len(before) + 1)
    orphan = after - before
    assert before <= after and len(orphan) == 1, (
        f"after the refused CreateDeployment GetDeployments kept {len(before & after)} of "
        f"{len(before)} deployments and added {len(orphan)}, expected one added"
    )
    orphan_id = next(iter(orphan))
    kept = apigw.get_deployment(restApiId=api_id, deploymentId=orphan_id)
    assert kept.get("description") == "past the limit", (
        f"the kept deployment carries description {kept.get('description')!r}"
    )
    bound = apigw.get_stages(restApiId=api_id, deploymentId=orphan_id).get("item", [])
    assert bound == [], f"the kept deployment is bound to {len(bound)} stage(s), expected none"

    apigw.create_stage(
        restApiId=api_id, stageName=bad_stage, deploymentId=orphan_id, variables={"body": at_limit}
    )
    _await_body(ctx, ctx.api_url(api_id, bad_stage), {"body": at_limit})


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
