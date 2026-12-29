"""create-rest-api-without-endpoint-configuration-is-edge-optimized."""
from __future__ import annotations

import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-rest-api-without-endpoint-configuration-is-edge-optimized"
GROUP = "endpoint-type"
SERVICES = ["apigateway"]

_STAGE = "prod"
_ID = re.compile(r"[a-z0-9]{10}")


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _get(url, verify):
    """(status, text) of one GET; status None when nothing answered."""
    try:
        with urllib.request.urlopen(url, timeout=20, context=_ssl_context(verify)) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()
    except (OSError, ValueError):
        return None, None


def _await_ok(ctx, url, budget_s=180.0):
    """GET until 200; a stage still coming up answers None, 403 or 404."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(budget_s, left - 90.0))
    trail = []
    while True:
        status, text = _get(url, ctx.http_verify)
        trail.append(status)
        if status == 200:
            return text
        if time.monotonic() > deadline:
            raise AssertionError(f"the stage never answered 200: {trail[-5:]!r}, body {text!r}")
        time.sleep(2)


def _types_until(ctx, ag, api_id, want, budget_s=120.0):
    """GetRestApi until endpointConfiguration.types equals ``want``."""
    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(10.0, min(budget_s, left - 90.0))
    while True:
        api = ag.get_rest_api(restApiId=api_id)
        types = api.get("endpointConfiguration", {}).get("types")
        if types == want:
            return api
        if time.monotonic() > deadline:
            raise AssertionError(f"GetRestApi types read {types!r}, expected {want!r}")
        time.sleep(2)


def _drop_api(ag, api_id):
    """DeleteRestApi with bounded backoff on the account's delete rate."""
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


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """A REST API created without endpointConfiguration is EDGE: the create and GetRestApi say so, its
    stage serves, and the replace at /endpointConfiguration/types/EDGE turns it REGIONAL.

    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/api-gateway-api-endpoint-types.html
    """
    ag = ctx.client("apigateway")
    created = ag.create_rest_api(name=ctx.unique_name("sim2real-edgedefault-"),
                                 tags={"sim2real": CHECK})
    api_id = created["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(ag, a))
    root_id = created["rootResourceId"]
    assert _ID.fullmatch(api_id), f"CreateRestApi answered id {api_id!r}"
    assert _ID.fullmatch(root_id), f"CreateRestApi answered rootResourceId {root_id!r}"
    assert created.get("endpointConfiguration", {}).get("types") == ["EDGE"], (
        f"CreateRestApi without endpointConfiguration answered {created.get('endpointConfiguration')!r}")

    read = ag.get_rest_api(restApiId=api_id)
    assert read.get("endpointConfiguration", {}).get("types") == ["EDGE"], (
        f"GetRestApi reads endpointConfiguration {read.get('endpointConfiguration')!r}")

    ag.put_method(restApiId=api_id, resourceId=root_id, httpMethod="GET", authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=root_id, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=root_id, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=root_id, httpMethod="GET",
                                statusCode="200",
                                responseTemplates={"application/json": '{"edge": "served"}'})
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    text = _await_ok(ctx, ctx.api_url(api_id, _STAGE))
    assert text == '{"edge": "served"}', f"the EDGE stage served {text!r}"

    # The replace path names the stored type, so it resolves only on an API that holds EDGE.
    updated = ag.update_rest_api(
        restApiId=api_id,
        patchOperations=[{"op": "replace", "path": "/endpointConfiguration/types/EDGE",
                          "value": "REGIONAL"}])
    assert updated.get("endpointConfiguration", {}).get("types") == ["REGIONAL"], (
        f"UpdateRestApi EDGE->REGIONAL answered {updated.get('endpointConfiguration')!r}")
    _types_until(ctx, ag, api_id, ["REGIONAL"])
    after = _await_ok(ctx, ctx.api_url(api_id, _STAGE))
    assert after == '{"edge": "served"}', f"the stage served {after!r} once REGIONAL"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
