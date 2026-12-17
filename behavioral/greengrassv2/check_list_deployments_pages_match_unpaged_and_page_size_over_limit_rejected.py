"""list-deployments-pages-match-unpaged-and-page-size-over-limit-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-deployments-pages-match-unpaged-and-page-size-over-limit-rejected"
GROUP = "pagination"
SERVICES = ["greengrassv2"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"

_REVISIONS = 3
_PAGE_LIMIT = 100


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settle(read, ok, label: str, cap_s: float):
    """Poll ``read()`` every 2 s until ``ok(value)``; raise naming the last value."""
    end = time.monotonic() + cap_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() >= end:
            raise AssertionError(f"{label} not reached in {cap_s:.0f}s; last {value!r}")
        time.sleep(2)


def _retire(gg, dep_id: str) -> None:
    """Cancel the deployment while it is ACTIVE, then delete it; only its not-found ends early."""
    if gg.get_deployment(deploymentId=dep_id)["deploymentStatus"] == "ACTIVE":
        gg.cancel_deployment(deploymentId=dep_id)
        _settle(lambda: gg.get_deployment(deploymentId=dep_id)["deploymentStatus"],
                lambda s: s != "ACTIVE", "deployment no longer ACTIVE", 60)
    for attempt in range(6):
        try:
            gg.delete_deployment(deploymentId=dep_id)
            return
        except ClientError as exc:
            # The delete can be refused until the cancel has taken effect.
            if exc.response["Error"]["Code"] != "ConflictException" or attempt == 5:
                raise
        time.sleep(2 ** attempt)


def _refusal(call) -> tuple:
    """(code, message) of the ClientError ``call`` raises; a success fails the check."""
    try:
        got = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _unpaged(gg, target: str) -> list:
    """One ListDeployments call (historyFilter ALL, default page size) for ``target``."""
    resp = gg.list_deployments(targetArn=target, historyFilter="ALL")
    assert "nextToken" not in resp, f"{_REVISIONS} revisions did not fit one default page"
    return resp["deployments"]


def _paged(gg, target: str) -> tuple:
    """ListDeployments with maxResults=1 followed to the end; (items, page sizes)."""
    items, sizes, token = [], [], None
    for _ in range(_REVISIONS + 3):
        kwargs = {"targetArn": target, "historyFilter": "ALL", "maxResults": 1}
        if token:
            kwargs["nextToken"] = token
        resp = gg.list_deployments(**kwargs)
        items.extend(resp["deployments"])
        sizes.append(len(resp["deployments"]))
        token = resp.get("nextToken")
        if not token:
            return items, sizes
    raise AssertionError(f"paging did not end within {_REVISIONS + 3} pages; sizes {sizes!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ListDeployments paged one item at a time yields exactly the unpaged revisions of a target,
    none twice; maxResults 100 is served and 101 is refused with a ValidationException.

    Reference: https://docs.aws.amazon.com/greengrass/v2/APIReference/API_ListDeployments.html
    """
    gg = ctx.client("greengrassv2")
    iot = ctx.client("iot")
    group = ctx.unique_name("sim2real-ggv2-page-tg-")

    target = iot.create_thing_group(thingGroupName=group,
                                    tags=[{"Key": "sim2real", "Value": group}])["thingGroupArn"]
    ctx.on_cleanup(_teardown(lambda g=group: iot.delete_thing_group(thingGroupName=g),
                             "ResourceNotFoundException"))

    created = []
    for n in range(_REVISIONS):
        dep_id = gg.create_deployment(targetArn=target, deploymentName=f"{group}-{n}",
                                      tags={"sim2real": group})["deploymentId"]
        ctx.on_cleanup(_teardown(lambda d=dep_id: _retire(gg, d), "ResourceNotFoundException"))
        assert re.fullmatch(_UUID, dep_id), f"deploymentId {dep_id!r} is not a UUID"
        created.append(dep_id)
    for dep_id in created[:-1]:
        _settle(lambda d=dep_id: gg.get_deployment(deploymentId=d)["deploymentStatus"],
                lambda s: s == "INACTIVE", "superseded revision INACTIVE", 60)

    whole = _settle(
        lambda: _unpaged(gg, target),
        lambda ds: sorted(d["deploymentId"] for d in ds) == sorted(created)
        and sum(d["deploymentStatus"] == "ACTIVE" for d in ds) == 1,
        "unpaged list settled on every revision", 90,
    )
    items, sizes = _paged(gg, target)
    assert all(s <= 1 for s in sizes), f"maxResults=1 returned pages of sizes {sizes!r}"
    ids = [d["deploymentId"] for d in items]
    assert len(ids) == len(set(ids)), f"a revision appeared on two pages: {ids!r}"
    by_id = {d["deploymentId"]: d for d in whole}
    assert {d["deploymentId"]: d for d in items} == by_id, (
        f"paged items {items!r} differ from the unpaged list {whole!r}"
    )
    assert sorted(ids) == sorted(created), f"paging yielded {len(ids)} of {len(created)} revisions"

    top = gg.list_deployments(targetArn=target, historyFilter="ALL", maxResults=_PAGE_LIMIT)
    top_ids = sorted(d["deploymentId"] for d in top["deployments"])
    assert top_ids == sorted(created), f"maxResults={_PAGE_LIMIT} listed {len(top_ids)} revisions"
    got = _refusal(lambda: gg.list_deployments(targetArn=target, historyFilter="ALL",
                                               maxResults=_PAGE_LIMIT + 1))
    want = ("ValidationException",
            f"1 validation error detected: Value '{_PAGE_LIMIT + 1}' at 'maxResults' failed to "
            f"satisfy constraint: Member must have value less than or equal to {_PAGE_LIMIT}")
    assert got == want, f"maxResults={_PAGE_LIMIT + 1} gave {got!r}, expected {want!r}"

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
