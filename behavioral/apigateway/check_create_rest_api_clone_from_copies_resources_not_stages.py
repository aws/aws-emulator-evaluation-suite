"""create-rest-api-clone-from-copies-resources-not-stages."""
from __future__ import annotations

import json
import time

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-rest-api-clone-from-copies-resources-not-stages"
GROUP = "state-machine"
SERVICES = ["apigateway"]

_GONE = ("NotFoundException",)


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateRestApi with cloneFrom copies the source's resource tree, methods and integrations into
    a new API with no stages or deployments, and the copy stays independent of later source edits.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/API_CreateRestApi.html
    """
    ag = ctx.client("apigateway")
    marker = ctx.unique_name("served-")
    src_id = _new_api(ctx, ag, ctx.unique_name("sim2real-clonesrc-"), description="clone source")
    src_root = _root_id(ag, src_id)
    items = _retry(ag.create_resource, restApiId=src_id, parentId=src_root, pathPart="items")["id"]
    item = _retry(ag.create_resource, restApiId=src_id, parentId=items, pathPart="{id}")["id"]
    _mock_get(ag, src_id, items, json.dumps({"marker": marker}))
    _retry(ag.put_method, restApiId=src_id, resourceId=item, httpMethod="DELETE",
           authorizationType="NONE", requestParameters={"method.request.path.id": True})
    _retry(ag.put_integration, restApiId=src_id, resourceId=item, httpMethod="DELETE", type="MOCK",
           requestTemplates={"application/json": '{"statusCode": 204}'})
    _deploy(ctx, ag, src_id, "live")

    clone_name = ctx.unique_name("sim2real-clone-")
    clone_id = _new_clone(ctx, ag, clone_name, src_id)
    assert clone_id != src_id, "the clone was given the source's own id"

    got = ag.get_rest_api(restApiId=clone_id)
    assert (got["name"], got.get("description")) == (clone_name, "clone source"), (
        f"the clone's name/description {(got['name'], got.get('description'))!r}; expected its own "
        f"name and the source's description"
    )
    tree = _tree(ag, clone_id)
    assert sorted(tree) == ["/", "/items", "/items/{id}"], f"the clone's resource paths {sorted(tree)!r}"
    assert tree["/items"]["methods"] == ["GET"], f"/items methods on the clone {tree['/items']!r}"
    assert tree["/items/{id}"]["methods"] == ["DELETE"], f"/items/{{id}} methods {tree['/items/{id}']!r}"
    src_tree = _tree(ag, src_id)
    # The copy keeps each resource's id, scoped now to the new API.
    differing = sorted(p for p in tree if tree[p]["id"] != src_tree[p]["id"])
    assert differing == [], f"the clone renumbered the resources at {differing!r}"

    method = ag.get_method(restApiId=clone_id, resourceId=tree["/items/{id}"]["id"], httpMethod="DELETE")
    assert method.get("requestParameters") == {"method.request.path.id": True}, (
        f"the cloned DELETE method's requestParameters {method.get('requestParameters')!r}"
    )
    integ = ag.get_integration(restApiId=clone_id, resourceId=tree["/items"]["id"], httpMethod="GET")
    assert integ["type"] == "MOCK", f"the cloned GET integration type {integ['type']!r}"
    resp = integ["integrationResponses"]["200"]["responseTemplates"]
    assert resp == {"application/json": json.dumps({"marker": marker})}, (
        f"the cloned integration response templates {resp!r}"
    )

    stages = ag.get_stages(restApiId=clone_id)["item"]
    deployments = ag.get_deployments(restApiId=clone_id).get("items", [])
    assert (stages, deployments) == ([], []), (
        f"a clone carries no stages or deployments; got {len(stages)} stage(s) and "
        f"{len(deployments)} deployment(s)"
    )

    _retry(ag.delete_resource, restApiId=src_id, resourceId=item)
    after = _tree(ag, clone_id)
    assert sorted(after) == ["/", "/items", "/items/{id}"], (
        f"deleting a source resource changed the clone's tree to {sorted(after)!r}"
    )
    assert sorted(_tree(ag, src_id)) == ["/", "/items"], "the source still lists the deleted resource"

    _deploy(ctx, ag, clone_id, "copy")
    status, text = _poll_get(ctx, f"{ctx.rest_api_url(clone_id, 'copy')}/items")
    assert (status, text) == (200, json.dumps({"marker": marker})), (
        f"the deployed clone's GET /items answered {status} {text[:200]!r}"
    )


def _retry(fn, **kw):
    """Call ``fn`` through the control plane's per-account request rate."""
    for attempt in range(8):
        try:
            return fn(**kw)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == 7:
                raise
            time.sleep(min(8.0, 1.0 * (2 ** attempt)))
    raise AssertionError("unreachable")


def _delete_api(ag, api_id: str) -> None:
    """DeleteRestApi admits one call per 30 s per account, so a throttle waits its turn."""
    deadline = time.monotonic() + 240
    while True:
        try:
            ag.delete_rest_api(restApiId=api_id)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code in _GONE:
                return
            if code != "TooManyRequestsException" or time.monotonic() > deadline:
                raise
            time.sleep(2)


def _new_api(ctx, ag, name: str, **extra) -> str:
    api_id = _retry(ag.create_rest_api, name=name, endpointConfiguration={"types": ["REGIONAL"]},
                    tags={"sim2real": CHECK}, **extra)["id"]
    ctx.on_cleanup(lambda a=api_id: _delete_api(ag, a))
    return api_id


def _new_clone(ctx, ag, name: str, src_id: str) -> str:
    """Clone ``src_id``; a source created moments ago may not resolve as a cloneFrom id yet."""
    deadline = time.monotonic() + 90
    while True:
        try:
            return _new_api(ctx, ag, name, cloneFrom=src_id)
        except ClientError as exc:
            err = exc.response["Error"]
            unresolved = (err["Code"], err.get("Message")) == (
                "BadRequestException", "Invalid REST API identifier specified")
            if not unresolved or time.monotonic() > deadline:
                raise
            time.sleep(2)


def _root_id(ag, api_id: str) -> str:
    return next(r["id"] for r in ag.get_resources(restApiId=api_id)["items"] if r["path"] == "/")


def _tree(ag, api_id: str) -> dict:
    """path -> {id, sorted method names}, over every page of GetResources."""
    out, position = {}, None
    while True:
        page = ag.get_resources(restApiId=api_id, limit=500, **({"position": position} if position else {}))
        for r in page["items"]:
            out[r["path"]] = {"id": r["id"], "methods": sorted(r.get("resourceMethods", {}))}
        position = page.get("position")
        if not position:
            return out


def _mock_get(ag, api_id: str, resource_id: str, body: str) -> None:
    common = {"restApiId": api_id, "resourceId": resource_id, "httpMethod": "GET"}
    _retry(ag.put_method, authorizationType="NONE", **common)
    _retry(ag.put_integration, type="MOCK", requestTemplates={"application/json": '{"statusCode": 200}'},
           **common)
    _retry(ag.put_method_response, statusCode="200", **common)
    _retry(ag.put_integration_response, statusCode="200",
           responseTemplates={"application/json": body}, **common)


def _deploy(ctx, ag, api_id: str, stage: str) -> None:
    _retry(ag.create_deployment, restApiId=api_id, stageName=stage)


def _poll_get(ctx, url: str, budget_s: float = 180.0):
    """GET ``url`` until the new stage stops answering 403/404 while it reaches the edge."""
    deadline = time.monotonic() + budget_s
    last = (None, "")
    while True:
        try:
            r = requests.get(url, timeout=20, verify=ctx.http_verify)
            last = (r.status_code, r.text)
            if r.status_code not in (403, 404):
                return last
        except requests.RequestException as exc:
            last = (None, repr(exc))
        if time.monotonic() > deadline:
            return last
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
