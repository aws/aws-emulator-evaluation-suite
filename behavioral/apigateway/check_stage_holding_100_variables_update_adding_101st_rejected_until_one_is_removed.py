"""stage-holding-100-variables-update-adding-101st-rejected-until-one-is-removed."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stage-holding-100-variables-update-adding-101st-rejected-until-one-is-removed"
GROUP = "stage-variables"
SERVICES = ["apigateway"]

# The documented, non-adjustable number of stage variables one stage holds.
_PER_STAGE = 100



def _expect_refusal(fn) -> tuple[str, str]:
    """``fn``'s error code and message; a call that goes through fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        e = exc.response["Error"]
        return e.get("Code", ""), e.get("Message", "")
    raise AssertionError(f"the update went through although it should be refused: {answer!r}")


def _delete_api(apigw, api_id: str) -> None:
    """DeleteRestApi is throttled per account; back off on its throttle, at most six attempts."""
    delay = 5.0
    for attempt in range(6):
        try:
            apigw.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 5:
                raise
        # poll-interval: the account-wide DeleteRestApi throttle needs seconds, not a fast retry
        time.sleep(delay)
        delay = min(delay * 2, 40.0)


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _probe(url: str, verify) -> tuple[int | None, dict]:
    """Status and JSON body of one GET; ``(None, {})`` when nothing answered."""
    try:
        with urllib.request.urlopen(url, timeout=20, context=_ssl_context(verify)) as resp:
            raw, status = resp.read(), resp.status
    except urllib.error.HTTPError as exc:
        raw, status = exc.read(), exc.code
    except OSError:
        return None, {}
    try:
        doc = json.loads(raw.decode("utf-8", "replace"))
    except ValueError:
        doc = {}
    return status, doc if isinstance(doc, dict) else {}


def _serves(ctx, url: str, want: dict) -> tuple[int | None, dict]:
    """Read the stage until its body equals ``want`` or the bounded deadline passes."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(20.0, min(120.0, left - 60.0))
    while True:
        status, doc = _probe(url, ctx.http_verify)
        if status == 200 and doc == want:
            return status, doc
        if time.monotonic() >= deadline:
            return status, doc
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "plane:control", "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """A stage holding 100 variables accepts a new value for an existing key but refuses a 101st
    key with BadRequestException; once one variable is removed the same new key is accepted
    and the stage's mapping template serves its value.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-execution-service-limits-table.html
    """
    apigw = ctx.client("apigateway")
    marker = re.sub(r"[^A-Za-z0-9]", "", ctx.unique_name("m"))
    full = {f"slot{i:03d}": f"v{i}" for i in range(_PER_STAGE)}
    extra = "extra"
    assert len(full) == 100 and extra not in full, "the variable set is not 100 distinct keys"

    api = apigw.create_rest_api(
        name=ctx.unique_name("sim2real-stgvar-cnt-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )
    api_id = api["id"]
    ctx.on_cleanup(lambda a=api_id: _delete_api(apigw, a))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"rest api id is not 10 lowercase chars: {api_id!r}"
    root = api["rootResourceId"]

    apigw.put_method(restApiId=api_id, resourceId=root, httpMethod="GET",
                     authorizationType="NONE")
    apigw.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET",
                              statusCode="200")
    apigw.put_integration_response(
        restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json":
                           '{"first": "$stageVariables.slot000", "extra": "$stageVariables.extra"}'},
    )
    dep = apigw.create_deployment(restApiId=api_id)["id"]

    stage = "full"
    apigw.create_stage(restApiId=api_id, stageName=stage, deploymentId=dep, variables=full,
                       tags={"sim2real": CHECK})
    held = apigw.get_stage(restApiId=api_id, stageName=stage).get("variables") or {}
    assert held == full, f"GetStage holds {len(held)} variables, expected the 100 created"

    replaced = apigw.update_stage(restApiId=api_id, stageName=stage, patchOperations=[
        {"op": "replace", "path": "/variables/slot000", "value": marker}])
    now = replaced.get("variables") or {}
    assert len(now) == 100 and now.get("slot000") == marker, (
        f"replacing an existing key at the limit gave {len(now)} variables, "
        f"slot000={now.get('slot000')!r}, expected 100 with the new value"
    )

    url = ctx.api_url(api_id, stage)
    status, doc = _serves(ctx, url, {"first": marker, "extra": ""})
    assert status == 200 and doc == {"first": marker, "extra": ""}, (
        f"the stage at 100 variables served {status!r} {doc!r}"
    )

    refusal = _expect_refusal(lambda: apigw.update_stage(
        restApiId=api_id, stageName=stage, patchOperations=[
            {"op": "replace", "path": f"/variables/{extra}", "value": marker}]))
    assert refusal == ("BadRequestException", "Too many stage variables defined.  Limit is 100."), (
        f"adding a 101st variable gave {refusal!r}"
    )
    after = apigw.get_stage(restApiId=api_id, stageName=stage).get("variables") or {}
    assert len(after) == 100 and extra not in after, (
        f"the refused update left {len(after)} variables, extra present: {extra in after}"
    )

    apigw.update_stage(restApiId=api_id, stageName=stage, patchOperations=[
        {"op": "remove", "path": "/variables/slot099"}])
    added = apigw.update_stage(restApiId=api_id, stageName=stage, patchOperations=[
        {"op": "replace", "path": f"/variables/{extra}", "value": marker}])
    final = added.get("variables") or {}
    assert len(final) == 100 and final.get(extra) == marker and "slot099" not in final, (
        f"after removing one variable the new key gave {len(final)} variables, "
        f"extra={final.get(extra)!r}, slot099 present: {'slot099' in final}"
    )
    status, doc = _serves(ctx, url, {"first": marker, "extra": marker})
    assert status == 200 and doc == {"first": marker, "extra": marker}, (
        f"the stage did not serve the newly added variable: {status!r} {doc!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
