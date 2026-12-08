"""disabled-default-endpoint-keeps-serving-until-the-api-is-redeployed."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.request
import uuid

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disabled-default-endpoint-keeps-serving-until-the-api-is-redeployed"
GROUP = "deployments-stages"
SERVICES = ["apigateway"]

_FORBIDDEN = {"message": "Forbidden"}
_SETTLE_READS = 3
# Reads of the held API once its redeployed twin refuses.
_HELD_READS = 5
# Each stage wait: a redeploy reaches the default endpoint within a few minutes.
_STAGE_WAIT_S = 300.0
# The whole check: two APIs and three stage waits.
_CHECK_BUDGET_S = 1200.0


def _delete_api(ctx, api_id):
    """DeleteRestApi admits about one call per 30 s per account: the SDK's own retries wait out a
    throttle inside one call, and a delete still throttled after them is tried again later."""
    ag = ctx.client("apigateway",
                    config=Config(retries={"mode": "standard", "total_max_attempts": 10}))
    for attempt in range(4):
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NotFoundException":
                return
            if code != "TooManyRequestsException" or attempt == 3:
                raise
        time.sleep(2.0 * 4 ** attempt)

def _ssl_context(verify):
    """The TLS context a urllib call needs for ctx.http_verify's value."""
    if verify is False:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _fetch(ctx, url):
    """(status, body text) of an unsigned GET; status is None while a new API's hostname does not
    resolve yet."""
    req = urllib.request.Request(url, method="GET")
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ssl_context(ctx.http_verify)) as r:
            return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode("utf-8", "replace")
    except urllib.error.URLError as exc:
        return None, str(exc.reason)


def _wait_steady(ctx, url, want, what, budget_s=_STAGE_WAIT_S):
    """Poll until ``want(answer)`` holds on several consecutive reads; returns the last answer."""
    budget_s = min(budget_s, max(30.0, (ctx.time_left() or _CHECK_BUDGET_S) - 150.0))
    start = time.monotonic()
    streak, last = 0, None
    while True:
        last = _fetch(ctx, url)
        streak = streak + 1 if want(last) else 0
        if streak >= _SETTLE_READS:
            return last
        if time.monotonic() - start > budget_s:
            raise AssertionError(f"waited {budget_s:.0f}s for {what} at the stage; last answer "
                                 f"{last!r}")
        time.sleep(1.0)


def _mock_api(ctx, ag, marker):
    """A REGIONAL REST API whose GET / answers a MOCK body carrying ``marker``."""
    created = ag.create_rest_api(
        name=ctx.unique_name("sim2real-behav-noexec-"),
        description="sim2real default endpoint toggle",
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )
    api_id = created["id"]
    ctx.on_cleanup(lambda a=api_id: _delete_api(ctx, a))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    ag.put_method(restApiId=api_id, resourceId=root, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=root, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200")
    ag.put_integration_response(
        restApiId=api_id, resourceId=root, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": json.dumps({"marker": marker})})
    return created, api_id


def _serves(marker):
    return lambda answer: answer[0] == 200 and marker in answer[1]


def _refuses(answer):
    try:
        body = json.loads(answer[1])
    except ValueError:
        return False
    return answer[0] == 403 and body == _FORBIDDEN


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:data-plane",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A REST API defaults to serving its execute-api endpoint; disabling it changes nothing at a
    stage until the API is redeployed, after which the same URL answers 403 Forbidden.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/rest-api-disable-default-endpoint.html
    """
    ag = ctx.client("apigateway")
    stage = f"s{uuid.uuid4().hex[:8]}"
    apis = {}
    for role in ("held", "control"):
        marker = uuid.uuid4().hex
        created, api_id = _mock_api(ctx, ag, marker)
        assert created.get("disableExecuteApiEndpoint") is False, (
            f"CreateRestApi without the member should answer disableExecuteApiEndpoint=False, "
            f"got {created.get('disableExecuteApiEndpoint')!r}"
        )
        first = ag.create_deployment(restApiId=api_id, stageName=stage)["id"]
        apis[role] = {"id": api_id, "marker": marker, "first": first,
                      "url": ctx.api_url(api_id, stage)}

    for role, api in apis.items():
        read = ag.get_rest_api(restApiId=api["id"])
        assert read.get("disableExecuteApiEndpoint") is False, (
            f"GetRestApi of the {role} API created without the member should report "
            f"disableExecuteApiEndpoint=False, got {read.get('disableExecuteApiEndpoint')!r}"
        )
        _wait_steady(ctx, api["url"], _serves(api["marker"]),
                     f"the {role} API's default endpoint to serve its marker")

    for role, api in apis.items():
        ag.update_rest_api(restApiId=api["id"], patchOperations=[
            {"op": "replace", "path": "/disableExecuteApiEndpoint", "value": "True"}])
        flag = ag.get_rest_api(restApiId=api["id"]).get("disableExecuteApiEndpoint")
        assert flag is True, (
            f"GetRestApi of the {role} API after the patch should report "
            f"disableExecuteApiEndpoint=True, got {flag!r}"
        )

    control = apis["control"]
    ag.create_deployment(restApiId=control["id"], stageName=stage)
    refused = _wait_steady(ctx, control["url"], _refuses,
                           "the redeployed control API to refuse its default endpoint")
    assert control["marker"] not in refused[1], (
        f"the refused control answer still carried the MOCK body: {refused!r}"
    )

    # The held API carries the same stored setting as the twin, which already refuses, but its
    # stage still runs the deployment taken before the patch, so it keeps serving.
    held = apis["held"]
    still = ag.get_stage(restApiId=held["id"], stageName=stage)["deploymentId"]
    assert still == held["first"], (
        f"the held stage should still point at its first deployment, got {still!r}"
    )
    answers = []
    for _ in range(_HELD_READS):
        answers.append(_fetch(ctx, held["url"]))
        time.sleep(1.0)
    off = [a for a in answers if not _serves(held["marker"])(a)]
    assert off == [], (
        f"the disabled but not redeployed API stopped serving its first deployment; "
        f"{len(off)} of {_HELD_READS} reads were not its marker: {off[:3]!r}"
    )

    second = ag.create_deployment(restApiId=held["id"], stageName=stage)["id"]
    assert second != held["first"], f"the redeploy returned the first deployment id {second!r}"
    after = _wait_steady(ctx, held["url"], _refuses,
                         "the held API to refuse its default endpoint once redeployed")
    assert held["marker"] not in after[1], (
        f"the refused held answer still carried the MOCK body: {after!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
