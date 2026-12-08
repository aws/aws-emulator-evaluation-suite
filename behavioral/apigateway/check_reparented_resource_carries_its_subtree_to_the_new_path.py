"""reparented-resource-carries-its-subtree-to-the-new-path."""
from __future__ import annotations

import json
import random
import time
import urllib.error
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reparented-resource-carries-its-subtree-to-the-new-path"
GROUP = "resources"
SERVICES = ["apigateway"]

_STAGE = "live"
_ITEM_TEMPLATE = '{"item": "$input.params(\'itemId\')"}'


def _calm(fn, *, attempts=8):
    """fn(), retried only while the control plane answers TooManyRequestsException."""
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "TooManyRequestsException" or attempt == attempts - 1:
                raise
            time.sleep(min(8.0, 0.5 * 2 ** attempt) + random.uniform(0, 0.3))
    raise AssertionError("unreachable")


def _drop_api(ag, api_id):
    """Delete the REST API; only NotFoundException means it is already gone."""
    try:
        _calm(lambda: ag.delete_rest_api(restApiId=api_id), attempts=10)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _signed_get(ctx, url):
    """(status, body) of a SigV4-signed GET to the stage."""
    from botocore.auth import SigV4Auth
    from botocore.awsrequest import AWSRequest
    from botocore.credentials import Credentials

    env = ctx.subprocess_env()
    assert env.get("AWS_ACCESS_KEY_ID"), "the run handed no credentials to sign the stage call with"
    creds = Credentials(env["AWS_ACCESS_KEY_ID"], env["AWS_SECRET_ACCESS_KEY"], env.get("AWS_SESSION_TOKEN"))
    req = AWSRequest(method="GET", url=url, headers={"Accept": "application/json"})
    SigV4Auth(creds, "execute-api", ctx.region).add_auth(req)
    out = urllib.request.Request(url, method="GET", headers=dict(req.headers.items()))
    try:
        with urllib.request.urlopen(out, timeout=20) as resp:  # noqa: S310 - https stage URL
            return resp.status, resp.read().decode()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read().decode()
    except urllib.error.URLError as exc:
        return None, repr(exc)


def _await(ctx, url, ok, want, *, budget_s=150.0):
    """Poll the stage until ok(status, body); a new deployment serves asynchronously."""
    left = ctx.time_left()
    deadline = time.monotonic() + (min(budget_s, left - 30) if left else budget_s)
    while True:
        got = _signed_get(ctx, url)
        if ok(*got):
            return got
        if time.monotonic() >= deadline:
            raise AssertionError(f"GET {url} answered {got!r}, never {want!r}")
        time.sleep(2)


def _tree(ag, api_id):
    """Every resource of the API keyed by id, read through GetResources pages."""
    items = {}
    pos = None
    while True:
        kw = {"restApiId": api_id, "limit": 500}
        if pos:
            kw["position"] = pos
        page = _calm(lambda kw=kw: ag.get_resources(**kw))
        for r in page["items"]:
            items[r["id"]] = r
        pos = page.get("position")
        if not pos:
            return items


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:endpoint",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Replacing a resource's parentId moves it with its whole subtree: GetResources recomputes every
    descendant path from the new parent, the root still has no parentId, and after a redeploy the
    stage serves the method at the new path and no longer at the old one.

    Reference: https://docs.aws.amazon.com/apigateway/latest/api/patch-operations.html
    """
    ag = ctx.client("apigateway")
    api = _calm(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-reparent-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK}))
    api_id = api["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(ag, a))

    root_id = api["rootResourceId"]
    alpha = _calm(lambda: ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="alpha"))["id"]
    beta = _calm(lambda: ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="beta"))["id"]
    shelf = _calm(lambda: ag.create_resource(restApiId=api_id, parentId=alpha, pathPart="shelf"))["id"]
    leaf = _calm(lambda: ag.create_resource(restApiId=api_id, parentId=shelf, pathPart="{itemId}"))["id"]
    _calm(lambda: ag.put_method(restApiId=api_id, resourceId=leaf, httpMethod="GET",
                                authorizationType="AWS_IAM",
                                requestParameters={"method.request.path.itemId": True}))
    _calm(lambda: ag.put_integration(restApiId=api_id, resourceId=leaf, httpMethod="GET", type="MOCK",
                                     requestTemplates={"application/json": '{"statusCode": 200}'}))
    _calm(lambda: ag.put_method_response(restApiId=api_id, resourceId=leaf, httpMethod="GET",
                                         statusCode="200"))
    _calm(lambda: ag.put_integration_response(restApiId=api_id, resourceId=leaf, httpMethod="GET",
                                              statusCode="200",
                                              responseTemplates={"application/json": _ITEM_TEMPLATE}))
    _calm(lambda: ag.create_deployment(restApiId=api_id, stageName=_STAGE))

    base = ctx.api_url(api_id, _STAGE)
    _await(ctx, f"{base}/alpha/shelf/k7", lambda st, body: (st, body) == (200, '{"item": "k7"}'),
           "200 {\"item\": \"k7\"}")

    moved = _calm(lambda: ag.update_resource(
        restApiId=api_id, resourceId=shelf,
        patchOperations=[{"op": "replace", "path": "/parentId", "value": beta}]))
    assert (moved["id"], moved["parentId"], moved["pathPart"], moved["path"]) == (
        shelf, beta, "shelf", "/beta/shelf"), f"UpdateResource answered {moved!r}"

    tree = _tree(ag, api_id)
    assert set(tree) == {root_id, alpha, beta, shelf, leaf}, f"GetResources lists ids {sorted(tree)!r}"
    assert "parentId" not in tree[root_id], f"the root lists a parent: {tree[root_id]!r}"
    assert tree[root_id]["path"] == "/", f"the root's path is {tree[root_id]['path']!r}"
    for rid, item in tree.items():
        if rid == root_id:
            continue
        parent = tree.get(item.get("parentId"))
        assert parent is not None, f"{item['path']!r} names a parent not in the tree: {item!r}"
        prefix = "" if parent["path"] == "/" else parent["path"]
        assert item["path"] == f"{prefix}/{item['pathPart']}", (
            f"{item!r} does not join its parent's path {parent['path']!r}")
    paths = {item["path"]: rid for rid, item in tree.items()}
    assert paths == {"/": root_id, "/alpha": alpha, "/beta": beta, "/beta/shelf": shelf,
                     "/beta/shelf/{itemId}": leaf}, f"paths after the move: {sorted(paths)!r}"
    assert tree[leaf]["parentId"] == shelf, f"the leaf's parent changed: {tree[leaf]!r}"
    assert tree[leaf].get("resourceMethods") == {"GET": {}}, f"the leaf's methods: {tree[leaf]!r}"

    # The stage keeps serving its deployed snapshot until a new deployment is made.
    assert _signed_get(ctx, f"{base}/alpha/shelf/k7") == (200, '{"item": "k7"}'), (
        "the undeployed move changed what the stage serves")

    _calm(lambda: ag.create_deployment(restApiId=api_id, stageName=_STAGE))
    _await(ctx, f"{base}/beta/shelf/m3", lambda st, body: (st, body) == (200, '{"item": "m3"}'),
           "200 {\"item\": \"m3\"}")
    # A signed request to a path no deployed resource matches is answered 404 naming the route.
    _await(ctx, f"{base}/alpha/shelf/k7", lambda st, body: st == 404 and "route alpha/shelf/k7 " in body,
           "404 naming route alpha/shelf/k7")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
