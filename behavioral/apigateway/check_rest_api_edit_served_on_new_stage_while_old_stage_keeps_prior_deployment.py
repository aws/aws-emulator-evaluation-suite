"""rest-api-edit-served-on-new-stage-while-old-stage-keeps-prior-deployment."""
from __future__ import annotations

import http.client
import json
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rest-api-edit-served-on-new-stage-while-old-stage-keeps-prior-deployment"
GROUP = "deployments-stages"
SERVICES = ["apigateway"]
_API_ID = re.compile(r"[a-z0-9]{10}")
_SUB_ID = re.compile(r"[a-z0-9]{1,10}")


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _drop_api(ag, api_id):
    """DeleteRestApi with a bounded, backed-off wait through its account-level throttle."""
    delay = 2.0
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
        time.sleep(delay)
        delay = min(delay * 2, 16.0)


def _get(url, verify):
    """(status, body) for one GET; (None, reason) when the connection gave no HTTP answer."""
    try:
        with urllib.request.urlopen(  # noqa: S310
            urllib.request.Request(url, method="GET"), context=_ssl_context(verify), timeout=20
        ) as resp:
            return resp.status, resp.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode("utf-8", "replace")
    except (OSError, http.client.HTTPException) as err:
        return None, repr(err)


def _serves(ctx, url, expected, budget_s=150.0):
    """Poll url until it answers 200 with `expected`; raise quoting the last answer."""
    left = ctx.time_left()
    cap = budget_s if left is None else max(5.0, min(budget_s, left - 60.0))
    deadline = time.monotonic() + cap
    while True:
        got = _get(url, ctx.http_verify)
        if got == (200, expected):
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{url} did not serve {expected!r}; last answer {got!r}")
        time.sleep(2.0)


def _set_revision(ag, api_id, leaf, revision):
    """Point the MOCK integration response at a body naming `revision`; return that body."""
    text = json.dumps({"revision": revision})
    ag.put_integration_response(
        restApiId=api_id, resourceId=leaf, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": text},
    )
    return text


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """An API edit is served only where it is redeployed: a new stage serves it while the existing
    stage keeps its earlier deployment, until that stage is itself redeployed.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/how-to-deploy-api.html
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(
        name=ctx.unique_name("sim2real-agw-redeploy-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    )["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(ag, a))
    assert _API_ID.fullmatch(api_id), f"REST API id {api_id!r} is not 10 lowercase alphanumerics"

    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    leaf = ag.create_resource(restApiId=api_id, parentId=root, pathPart="rev")["id"]
    assert _SUB_ID.fullmatch(root) and _SUB_ID.fullmatch(leaf) and root != leaf, (
        f"resource ids are not distinct lowercase alphanumerics: root={root!r} leaf={leaf!r}"
    )
    ag.put_method(restApiId=api_id, resourceId=leaf, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(
        restApiId=api_id, resourceId=leaf, httpMethod="GET", type="MOCK",
        requestTemplates={"application/json": '{"statusCode": 200}'},
    )
    ag.put_method_response(restApiId=api_id, resourceId=leaf, httpMethod="GET", statusCode="200")

    first = _set_revision(ag, api_id, leaf, "first")
    old_stage, new_stage = "blue", "green"
    dep_first = ag.create_deployment(restApiId=api_id, stageName=old_stage)["id"]
    assert _SUB_ID.fullmatch(dep_first), f"deployment id {dep_first!r} is not lowercase alphanumeric"
    old_url = f"{ctx.rest_api_url(api_id, old_stage)}/rev"
    _serves(ctx, old_url, first)

    second = _set_revision(ag, api_id, leaf, "second")
    dep_second = ag.create_deployment(restApiId=api_id, stageName=new_stage)["id"]
    assert _SUB_ID.fullmatch(dep_second) and dep_second != dep_first, (
        f"the second deployment id {dep_second!r} is malformed or repeats the first"
    )
    new_url = f"{ctx.rest_api_url(api_id, new_stage)}/rev"
    _serves(ctx, new_url, second)

    # The edit is demonstrably deployable, yet the existing stage still holds the first snapshot.
    held = [_get(old_url, ctx.http_verify) for _ in range(3)]
    assert held == [(200, first)] * 3, (
        f"stage {old_stage!r} served {held!r} after an undeployed-to-it edit, expected {first!r}"
    )
    pointer = ag.get_stage(restApiId=api_id, stageName=old_stage)["deploymentId"]
    assert pointer == dep_first, f"stage {old_stage!r} moved off its deployment without a redeploy"

    dep_third = ag.create_deployment(restApiId=api_id, stageName=old_stage)["id"]
    assert _SUB_ID.fullmatch(dep_third) and dep_third not in (dep_first, dep_second), (
        f"the third deployment id {dep_third!r} is malformed or repeats an earlier one"
    )
    _serves(ctx, old_url, second)
    want = {old_stage: dep_third, new_stage: dep_second}
    stages = None
    for _ in range(10):  # a listing read after the write is polled until it shows it
        stages = {s["stageName"]: s["deploymentId"] for s in ag.get_stages(restApiId=api_id)["item"]}
        if stages == want:
            break
        time.sleep(2.0)
    assert stages == want, f"after redeploying {old_stage!r} the stages point at {stages!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
