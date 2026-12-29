"""stage-variable-key-at-64-characters-resolves-on-the-stage-while-65-on-update-rejected."""
from __future__ import annotations

import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "stage-variable-key-at-64-characters-resolves-on-the-stage-while-65-on-update-rejected"
GROUP = "stage-variables"
SERVICES = ["apigateway"]

# The documented maximum key length is 64 characters; keys are word characters only.
_KEY_MAX = 64



def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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


def _get(url: str, verify) -> tuple[int | None, str]:
    """``(status, body)`` of one GET; ``None`` when no HTTP answer came back."""
    req = urllib.request.Request(url, headers={"Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ssl_context(verify)) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except OSError:
        return None, ""


def _serve(ctx, url: str, want: str) -> tuple[int | None, str]:
    """Poll the new stage until it answers 200 with a body naming ``want``, within the budget."""
    left = ctx.time_left()
    left = 300.0 if left is None else left
    deadline = time.monotonic() + max(20.0, min(120.0, left - 60.0))
    status, body = None, ""
    while time.monotonic() < deadline:
        status, body = _get(url, ctx.http_verify)
        if status == 200 and want in body:
            return status, body
        time.sleep(2)
    return status, body


@tags("axis:rejection", "cap:c3", "concern:data-plane", "concern:negative-classes",
      "plane:control", "plane:data", "dp:endpoint")
def run(ctx) -> None:
    """A stage variable whose key is exactly 64 characters is stored and substituted by the stage's
    mapping template, a second 64-character key is added by UpdateStage, and a 65-character key on
    UpdateStage is refused with BadRequestException, leaving the variables and the response unchanged.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-execution-service-limits-table.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/aws-api-gateway-stage-variables-reference.html
    """
    apigw = ctx.client("apigateway")
    api_name = ctx.unique_name("sim2real-stgvar-key-")
    token = re.sub(r"\W", "_", ctx.unique_name("v"))
    key_at = "k" * _KEY_MAX
    key_second = "q" * _KEY_MAX
    key_over = "z" * (_KEY_MAX + 1)
    assert len(key_at) == 64 and len(key_over) == 65, "key lengths are not 64 and 65"

    api = apigw.create_rest_api(
        name=api_name,
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )
    api_id = api["id"]
    ctx.on_cleanup(lambda a=api_id: _delete_api(apigw, a))
    assert re.fullmatch(r"[a-z0-9]{10}", api_id), f"rest api id has an unexpected shape: {api_id!r}"
    root_id = api["rootResourceId"]

    apigw.put_method(restApiId=api_id, resourceId=root_id, httpMethod="GET",
                     authorizationType="NONE")
    apigw.put_integration(restApiId=api_id, resourceId=root_id, httpMethod="GET", type="MOCK",
                          requestTemplates={"application/json": '{"statusCode": 200}'})
    apigw.put_method_response(restApiId=api_id, resourceId=root_id, httpMethod="GET",
                              statusCode="200")
    template = '{"echo": "$stageVariables.%s"}' % key_at
    apigw.put_integration_response(restApiId=api_id, resourceId=root_id, httpMethod="GET",
                                   statusCode="200",
                                   responseTemplates={"application/json": template})
    deployment_id = apigw.create_deployment(restApiId=api_id)["id"]

    stage = "live"
    created = apigw.create_stage(restApiId=api_id, stageName=stage, deploymentId=deployment_id,
                                 variables={key_at: token}, tags={"sim2real": CHECK})
    assert created.get("variables") == {key_at: token}, (
        f"CreateStage did not echo the 64-character key and its value: {created.get('variables')!r}"
    )

    read = apigw.get_stage(restApiId=api_id, stageName=stage)
    assert read.get("variables") == {key_at: token}, (
        f"GetStage did not return the 64-character key and its value: {read.get('variables')!r}"
    )

    url = ctx.api_url(api_id, stage)
    status, body = _serve(ctx, url, token)
    assert status == 200, f"the stage never answered 200; last status {status!r} body {body[:200]!r}"
    assert json.loads(body) == {"echo": token}, (
        f"the mapping template did not substitute the 64-character key's value: {body[:200]!r}"
    )

    added = apigw.update_stage(restApiId=api_id, stageName=stage, patchOperations=[
        {"op": "replace", "path": f"/variables/{key_second}", "value": "second"}])
    assert added.get("variables") == {key_at: token, key_second: "second"}, (
        f"UpdateStage did not add a second 64-character key: {added.get('variables')!r}"
    )

    code, msg = _refusal(lambda: apigw.update_stage(
        restApiId=api_id, stageName=stage, patchOperations=[
            {"op": "replace", "path": f"/variables/{key_over}", "value": "over"}]))
    assert (code, msg) == (
        "BadRequestException",
        f"The stage variable key '{key_over}' is too long.  The maximum length is 64.",
    ), f"a 65-character key on UpdateStage gave {(code, msg)!r}"

    after = apigw.get_stage(restApiId=api_id, stageName=stage)
    assert after.get("variables") == {key_at: token, key_second: "second"}, (
        f"the refused update changed the stage variables: {after.get('variables')!r}"
    )
    status, body = _get(url, ctx.http_verify)
    assert status == 200 and json.loads(body) == {"echo": token}, (
        f"the stage stopped substituting the 64-character key after the refusal: "
        f"status {status!r} body {body[:200]!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
