"""reparent-under-own-descendant-rejected."""
from __future__ import annotations

import random
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reparent-under-own-descendant-rejected"
GROUP = "resources"
SERVICES = ["apigateway"]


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


def _refusal(fn):
    """(code, message) of the ClientError fn raises; a success fails the check, naming the result."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _drop_api(ag, api_id):
    """Delete the REST API; only NotFoundException means it is already gone."""
    try:
        _calm(lambda: ag.delete_rest_api(restApiId=api_id), attempts=10)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _paths(ag, api_id):
    """{path: (id, parentId)} for every resource, read through GetResources pages."""
    out = {}
    pos = None
    while True:
        kw = {"restApiId": api_id, "limit": 500}
        if pos:
            kw["position"] = pos
        page = _calm(lambda kw=kw: ag.get_resources(**kw))
        for r in page["items"]:
            out[r["path"]] = (r["id"], r.get("parentId"))
        pos = page.get("position")
        if not pos:
            return out


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateResource refuses a parentId naming the resource's own descendant, which would cut the
    subtree off the root, and leaves the tree as it was; moving it under a sibling is accepted.
    """
    ag = ctx.client("apigateway")
    api = _calm(lambda: ag.create_rest_api(
        name=ctx.unique_name("sim2real-reparent-loop-"), endpointConfiguration={"types": ["REGIONAL"]},
        tags={"sim2real": CHECK}))
    api_id = api["id"]
    ctx.on_cleanup(lambda a=api_id: _drop_api(ag, a))

    root_id = api["rootResourceId"]
    dept = _calm(lambda: ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="dept"))["id"]
    other = _calm(lambda: ag.create_resource(restApiId=api_id, parentId=root_id, pathPart="other"))["id"]
    team = _calm(lambda: ag.create_resource(restApiId=api_id, parentId=dept, pathPart="team"))["id"]
    member = _calm(lambda: ag.create_resource(restApiId=api_id, parentId=team, pathPart="{memberId}"))["id"]
    before = _paths(ag, api_id)
    assert before == {"/": (root_id, None), "/dept": (dept, root_id), "/other": (other, root_id),
                      "/dept/team": (team, dept), "/dept/team/{memberId}": (member, team)}, (
        f"the built tree reads {before!r}")

    got = _refusal(lambda: ag.update_resource(
        restApiId=api_id, resourceId=dept,
        patchOperations=[{"op": "replace", "path": "/parentId", "value": member}]))
    assert got == ("BadRequestException", "Resources cannot be cyclical."), f"moving /dept under its grandchild: {got!r}"
    assert _paths(ag, api_id) == before, "the refused move changed the resource tree"

    moved = _calm(lambda: ag.update_resource(
        restApiId=api_id, resourceId=dept,
        patchOperations=[{"op": "replace", "path": "/parentId", "value": other}]))
    assert (moved["parentId"], moved["path"]) == (other, "/other/dept"), f"the legal move answered {moved!r}"
    after = _paths(ag, api_id)
    assert after == {"/": (root_id, None), "/other": (other, root_id), "/other/dept": (dept, other),
                     "/other/dept/team": (team, dept), "/other/dept/team/{memberId}": (member, team)}, (
        f"the tree after the legal move reads {after!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
