"""put-method-request-parameters-echo-and-reach-the-mapping-template."""
from __future__ import annotations

import http.client
import re
import ssl
import time
import urllib.error
import urllib.request

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-method-request-parameters-echo-and-reach-the-mapping-template"
GROUP = "method-request-parameters"
SERVICES = ["apigateway"]

_STAGE = "shelf"
_LABEL = {"sim2real": "method-request-params"}
_DECLARED = {
    "method.request.path.itemId": True,
    "method.request.querystring.view": False,
    "method.request.header.x-shelf": False,
}
# Renders the three declared parameters, as the method request carried them, separated by '|'.
_RENDER = "$input.params('itemId')|$input.params('view')|$input.params('x-shelf')"
_API_ID = re.compile(r"[a-z0-9]{10}")
_RESOURCE_ID = re.compile(r"[a-z0-9]{6,10}")


def _ssl_context(verify):
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _fetch(ctx, url: str, headers: dict) -> tuple[int, str]:
    """One GET; returns (status, body text), error statuses included; (None, reason) unanswered."""
    req = urllib.request.Request(url, method="GET", headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=20, context=_ssl_context(ctx.http_verify)) as resp:
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()
    except (OSError, http.client.HTTPException) as exc:
        # A new stage host may not resolve or accept connections yet.
        return None, repr(exc)


def _drop_api(ag, api_id: str):
    """DeleteRestApi, paced past its per-account rate; gone counts as done."""

    def undo() -> None:
        pause = 2.0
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
            time.sleep(pause)
            pause = min(pause * 2, 30.0)

    return undo


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """PutMethod answers the requestParameters it was given, path entry true included, GetMethod
    reads the same map, and each declared parameter reaches a mapping template on the stage.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_PutMethod.html
    Reference: https://docs.aws.amazon.com/apigateway/latest/developerguide/request-response-data-mappings.html
    """
    ag = ctx.client("apigateway")
    # The teardown paces DeleteRestApi itself, so its client makes one attempt per call.
    remover = ctx.client("apigateway", config=Config(retries={"max_attempts": 1}))
    api = ag.create_rest_api(name=ctx.unique_name("sim2real-mreqparams-"),
                             endpointConfiguration={"types": ["REGIONAL"]}, tags=_LABEL)
    api_id = api["id"]
    ctx.on_cleanup(_drop_api(remover, api_id))
    assert _API_ID.fullmatch(api_id), f"CreateRestApi returned id {api_id!r}"
    root = api["rootResourceId"]
    assert _RESOURCE_ID.fullmatch(root), f"CreateRestApi returned rootResourceId {root!r}"

    items_id = ag.create_resource(restApiId=api_id, parentId=root, pathPart="items")["id"]
    item_id = ag.create_resource(restApiId=api_id, parentId=items_id, pathPart="{itemId}")["id"]
    for made_id in (items_id, item_id):
        assert _RESOURCE_ID.fullmatch(made_id) and made_id != root, (
            f"CreateResource returned id {made_id!r}")
    assert items_id != item_id, f"two CreateResource calls returned the same id {items_id!r}"

    put = ag.put_method(restApiId=api_id, resourceId=item_id, httpMethod="GET",
                        authorizationType="NONE", requestParameters=dict(_DECLARED))
    assert put.get("requestParameters") == _DECLARED, (
        f"PutMethod answered requestParameters {put.get('requestParameters')!r}, expected {_DECLARED!r}")
    read = ag.get_method(restApiId=api_id, resourceId=item_id, httpMethod="GET")
    assert read.get("requestParameters") == _DECLARED, (
        f"GetMethod read requestParameters {read.get('requestParameters')!r}, expected {_DECLARED!r}")

    ag.put_integration(restApiId=api_id, resourceId=item_id, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=item_id, httpMethod="GET", statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=item_id, httpMethod="GET",
                                statusCode="200", responseTemplates={"application/json": _RENDER})
    ag.create_deployment(restApiId=api_id, stageName=_STAGE)
    base = ctx.api_url(api_id, _STAGE)

    item = "bk-" + ctx.unique_name("q")[-6:].lower()
    full_url = f"{base}/items/{item}?view=summary"
    # A new stage answers 403/404, or does not resolve, until it is reachable.
    left = ctx.time_left()
    deadline = time.monotonic() + (240.0 if left is None else max(5.0, min(240.0, left - 90)))
    while True:
        full = _fetch(ctx, full_url, {"x-shelf": "north"})
        if full[0] == 200 or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert full == (200, f"{item}|summary|north"), (
        f"GET with all three parameters rendered {full!r}, expected {(200, f'{item}|summary|north')!r}")

    bare = _fetch(ctx, f"{base}/items/{item}", {})
    assert bare == (200, f"{item}||"), (
        f"GET with only the path parameter rendered {bare!r}, expected the optional ones empty")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
