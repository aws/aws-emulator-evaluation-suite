"""put-integration-without-cache-key-parameters-reads-back-an-empty-list."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-integration-without-cache-key-parameters-reads-back-an-empty-list"
GROUP = "caching"
SERVICES = ["apigateway"]

_KEY = "method.request.header.x-shade"


def _paced(call, attempts: int = 8):
    """Run ``call``, backing off only while the control plane answers TooManyRequestsException."""
    for attempt in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == attempts - 1:
                raise
            time.sleep(min(20.0, 1.5 * 2**attempt))
    raise AssertionError("no attempt was made")


def _on_missing_ok(undo, *missing: str):
    """A cleanup that accepts only the resource's own not-found codes as already deleted."""

    def cleanup() -> None:
        try:
            _paced(undo, attempts=9)
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return cleanup


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An integration put without cacheKeyParameters holds an empty list, on its own read and inside
    GetMethod; a key added by PatchOperation then shows, and removing it returns the list to empty.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_PutIntegration.html
    """
    ag = ctx.client("apigateway")
    api_id = _paced(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-cachekeys-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK}))["id"]
    ctx.on_cleanup(_on_missing_ok(lambda: ag.delete_rest_api(restApiId=api_id), "NotFoundException"))
    root = next(r["id"] for r in _paced(lambda: ag.get_resources(restApiId=api_id))["items"]
                if r["path"] == "/")
    res = _paced(lambda: ag.create_resource(restApiId=api_id, parentId=root, pathPart="swatch"))["id"]
    where = {"restApiId": api_id, "resourceId": res, "httpMethod": "GET"}
    _paced(lambda: ag.put_method(authorizationType="AWS_IAM", requestParameters={_KEY: False},
                                 **where))

    put = _paced(lambda: ag.put_integration(
        type="MOCK", requestTemplates={"application/json": '{"statusCode": 200}'}, **where))
    assert put.get("cacheKeyParameters") == [], (
        f"PutIntegration with no cacheKeyParameters must answer an empty list; got {put!r}")
    read = _paced(lambda: ag.get_integration(**where))
    assert read.get("cacheKeyParameters") == [], (
        f"GetIntegration must read an empty list; got {read.get('cacheKeyParameters')!r}")
    embedded = _paced(lambda: ag.get_method(**where)).get("methodIntegration", {})
    assert embedded.get("cacheKeyParameters") == [], (
        f"GetMethod's methodIntegration must hold an empty list; got {embedded!r}")

    path = f"/cacheKeyParameters/{_KEY}"
    _paced(lambda: ag.update_integration(patchOperations=[{"op": "add", "path": path}], **where))
    added = _paced(lambda: ag.get_integration(**where)).get("cacheKeyParameters")
    assert added == [_KEY], f"after adding {_KEY!r} the integration reads {added!r}"
    _paced(lambda: ag.update_integration(patchOperations=[{"op": "remove", "path": path}], **where))
    emptied = _paced(lambda: ag.get_integration(**where)).get("cacheKeyParameters")
    assert emptied == [], f"after removing the only cache key the integration reads {emptied!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
