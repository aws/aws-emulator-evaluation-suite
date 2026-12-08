"""create-resource-nested-paths-join-the-parent-path-and-the-stage-serves-the-deepest."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-resource-nested-paths-join-the-parent-path-and-the-stage-serves-the-deepest"
GROUP = "resources"
SERVICES = ["apigateway"]


def _drop_api(ag, api_id: str) -> None:
    """DeleteRestApi is rate limited per account: back off on a throttle, at most 8 tries."""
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
            time.sleep(min(2 ** attempt, 20))


def _fetch(url: str, verify) -> tuple:
    """(status, body) of a GET, or (None, reason) while the new stage host does not answer yet."""
    try:
        r = requests.get(url, timeout=15, verify=verify)
    except requests.exceptions.ConnectionError as exc:
        return None, f"connection error: {exc}"
    return r.status_code, r.text


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """Each CreateResource answers its id, parentId, pathPart and a path that joins the parent's
    path to pathPart; GetResource agrees, and a deployed stage serves a method at the deepest path.
    """
    ag = ctx.client("apigateway")
    api_id = ag.create_rest_api(name=ctx.unique_name("sim2real-nested-"),
                                endpointConfiguration={"types": ["REGIONAL"]},
                                tags={"sim2real": "create-resource-nested-paths"})["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(ag, a))
    root = next(i for i in ag.get_resources(restApiId=api_id)["items"] if i["path"] == "/")

    chain = []
    parent_id, parent_path = root["id"], ""
    for part in ("shelves", "{shelfId}", "books"):
        made = ag.create_resource(restApiId=api_id, parentId=parent_id, pathPart=part)
        want_path = f"{parent_path}/{part}"
        got = {k: made.get(k) for k in ("parentId", "pathPart", "path")}
        assert got == {"parentId": parent_id, "pathPart": part, "path": want_path}, (
            f"CreateResource({part!r}) under {parent_path or '/'!r} answered {got!r}, expected "
            f"parentId of its parent, pathPart {part!r} and path {want_path!r}"
        )
        assert made.get("id") and made["id"] not in {c["id"] for c in chain} | {root["id"]}, (
            f"CreateResource({part!r}) answered id {made.get('id')!r}, not a fresh resource id"
        )
        chain.append(made)
        parent_id, parent_path = made["id"], want_path

    for made in chain:
        again = ag.get_resource(restApiId=api_id, resourceId=made["id"])
        pair = (again.get("parentId"), again.get("path"))
        assert pair == (made["parentId"], made["path"]), (
            f"GetResource of {made['path']!r} reads parentId/path {pair!r}, CreateResource answered "
            f"{(made['parentId'], made['path'])!r}"
        )
    listed = {i["path"] for p in ag.get_paginator("get_resources").paginate(restApiId=api_id)
              for i in p["items"]}
    want_listed = {"/", "/shelves", "/shelves/{shelfId}", "/shelves/{shelfId}/books"}
    assert listed == want_listed, f"GetResources lists paths {sorted(listed)!r}, expected {sorted(want_listed)!r}"

    deepest = chain[-1]["id"]
    ag.put_method(restApiId=api_id, resourceId=deepest, httpMethod="GET", authorizationType="NONE",
                  requestParameters={"method.request.path.shelfId": True})
    ag.put_integration(restApiId=api_id, resourceId=deepest, httpMethod="GET", type="MOCK",
                       requestTemplates={"application/json": '{"statusCode": 200}'})
    ag.put_method_response(restApiId=api_id, resourceId=deepest, httpMethod="GET", statusCode="200")
    ag.put_integration_response(
        restApiId=api_id, resourceId=deepest, httpMethod="GET", statusCode="200",
        responseTemplates={"application/json": '{"shelf": "$input.params(\'shelfId\')"}'},
    )
    ag.create_deployment(restApiId=api_id, stageName="lib")

    url = f"{ctx.rest_api_url(api_id, 'lib')}/shelves/s-42/books"
    left = ctx.time_left()
    deadline = time.monotonic() + (min(90.0, left - 30.0) if left else 90.0)
    while True:
        status, body = _fetch(url, ctx.http_verify)
        if status == 200 or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status == 200, f"GET /shelves/s-42/books answered {status} {body[:200]!r}, expected 200"
    assert json.loads(body) == {"shelf": "s-42"}, (
        f"the deepest resource served {body[:200]!r}, expected the shelfId segment echoed as 's-42'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
