"""create-resource-under-a-parent-of-another-rest-api-rejected."""
from __future__ import annotations

import json
import time
import uuid

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-resource-under-a-parent-of-another-rest-api-rejected"
GROUP = "resources"
SERVICES = ["apigateway"]

_STAGE = "tree"
_ROUTE_TEMPLATE = (
    '{"route": "$context.resourcePath", "resourceId": "$context.resourceId", '
    '"item": "$input.params(\'item\')"}'
)


def _paced(fn, attempts: int = 8):
    """Call ``fn``, waiting out the control plane's per-account request pacing between tries."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == attempts - 1:
                raise
            time.sleep(min(20.0, 2.0 * 2 ** attempt))
    raise AssertionError("unreachable")


def _drop_api(ag, api_id: str) -> None:
    try:
        _paced(lambda: ag.delete_rest_api(restApiId=api_id))
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a call that succeeds fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _new_api(ctx, ag, label: str) -> tuple[str, str]:
    api_id = _paced(lambda: ag.create_rest_api(
        name=ctx.unique_name(f"sim2real-restree-{label}-"),
        endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK},
    ))["id"]
    ctx.on_cleanup(lambda: _drop_api(ag, api_id))
    root = next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")
    return api_id, root


def _paths(ag, api_id: str) -> dict[str, str]:
    """Every resource of ``api_id`` as path -> parentId (the root has none)."""
    out: dict[str, str] = {}
    for page in ag.get_paginator("get_resources").paginate(restApiId=api_id):
        for item in page["items"]:
            out[item["path"]] = item.get("parentId", "")
    return out


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateResource answers the parentId and full path it attached the child under, and the
    stage routes that nesting; a parentId taken from a different REST API is refused.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_CreateResource.html
    """
    ag = ctx.client("apigateway")
    api_id, root = _new_api(ctx, ag, "a")
    other_id, other_root = _new_api(ctx, ag, "b")
    other_child = _paced(lambda: ag.create_resource(
        restApiId=other_id, parentId=other_root, pathPart="foreign"))

    shelf = _paced(lambda: ag.create_resource(restApiId=api_id, parentId=root, pathPart="shelf"))
    assert (shelf.get("parentId"), shelf.get("path")) == (root, "/shelf"), (
        f"CreateResource under the root answered parentId/path "
        f"{(shelf.get('parentId'), shelf.get('path'))!r}; expected the root id and '/shelf'"
    )
    item = _paced(lambda: ag.create_resource(
        restApiId=api_id, parentId=shelf["id"], pathPart="{item}"))
    assert item.get("parentId") == shelf["id"], (
        f"the nested child answered parentId {item.get('parentId')!r}, expected /shelf's id"
    )
    assert item.get("path") == "/shelf/{item}", f"the nested child answered path {item.get('path')!r}"

    # Refused: a parentId that exists, but under the other REST API.
    code, message = _refusal(lambda: ag.create_resource(
        restApiId=api_id, parentId=other_child["id"], pathPart="stray"))
    assert (code, message) == ("NotFoundException", "Invalid Resource identifier specified"), (
        f"a parentId from another REST API was refused with {(code, message)!r}"
    )
    mine, theirs = _paths(ag, api_id), _paths(ag, other_id)
    assert not any(p.endswith("/stray") for p in [*mine, *theirs]), (
        f"the refused child was created anyway: {sorted(mine)!r} / {sorted(theirs)!r}"
    )
    assert mine == {"/": "", "/shelf": root, "/shelf/{item}": shelf["id"]}, (
        f"GetResources on the API read {mine!r}"
    )

    # Its legal neighbour: the same pathPart under this API's own /shelf is accepted.
    stray = _paced(lambda: ag.create_resource(
        restApiId=api_id, parentId=shelf["id"], pathPart="stray"))
    assert (stray.get("parentId"), stray.get("path")) == (shelf["id"], "/shelf/stray"), (
        f"the control child answered {(stray.get('parentId'), stray.get('path'))!r}"
    )

    ag.put_method(restApiId=api_id, resourceId=item["id"], httpMethod="GET",
                  authorizationType="NONE")
    ag.put_integration(restApiId=api_id, resourceId=item["id"], httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=item["id"], httpMethod="GET",
                           statusCode="200")
    ag.put_integration_response(restApiId=api_id, resourceId=item["id"], httpMethod="GET",
                                statusCode="200",
                                responseTemplates={"application/json": _ROUTE_TEMPLATE})
    _paced(lambda: ag.create_deployment(restApiId=api_id, stageName=_STAGE))

    token = uuid.uuid4().hex[:12]
    url = f"{ctx.api_url(api_id, _STAGE)}/shelf/{token}"
    deadline = time.monotonic() + 120
    while True:
        resp = requests.get(url, timeout=15, verify=ctx.http_verify)
        if resp.status_code == 200:
            break
        assert time.monotonic() < deadline, (
            f"the deployed nested route never answered 200; last {resp.status_code}: {resp.text[:300]!r}"
        )
        time.sleep(2)
    body = json.loads(resp.text)
    want = {"route": "/shelf/{item}", "resourceId": item["id"], "item": token}
    assert body == want, f"the stage routed /shelf/{token} to {body!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
