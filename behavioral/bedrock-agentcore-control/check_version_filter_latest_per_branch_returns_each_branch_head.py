"""version-filter-latest-per-branch-returns-each-branch-head."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "version-filter-latest-per-branch-returns-each-branch-head"
GROUP = "query"
SERVICES = ["bedrock-agentcore-control"]

_MAIN = "mainline"
_SIDE = "experiment/side"
_COMPONENT = "promptSettings"


def _gone_ok(undo):
    """Cleanup wrapper: a bundle that is already gone is fine, any other failure raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise

    return run_undo


def _version_ids(client, bundle_id, version_filter):
    found = []
    token = None
    for _ in range(20):
        kwargs = {"bundleId": bundle_id, "maxResults": 100}
        if version_filter is not None:
            kwargs["filter"] = version_filter
        if token:
            kwargs["nextToken"] = token
        page = client.list_configuration_bundle_versions(**kwargs)
        found.extend(page["versions"])
        token = page.get("nextToken")
        if not token:
            return found
    raise AssertionError(f"version listing still paging after 20 pages for filter {version_filter!r}")


def _settle(client, bundle_id, version_filter, want, *, budget_s=60.0):
    """Poll the filtered listing until its version ids equal ``want``; return the summaries."""
    deadline = time.monotonic() + budget_s
    while True:
        summaries = _version_ids(client, bundle_id, version_filter)
        ids = sorted(s["versionId"] for s in summaries)
        if ids == sorted(want):
            return summaries
        if time.monotonic() > deadline:
            raise AssertionError(
                f"filter {version_filter!r} listed {ids!r}, expected exactly {sorted(want)!r}"
            )
        time.sleep(2)


def _commit(client, bundle_id, parent, branch, value):
    return client.update_configuration_bundle(
        bundleId=bundle_id,
        parentVersionIds=[parent],
        branchName=branch,
        components={_COMPONENT: {"configuration": {"temperature": value}}},
        commitMessage=f"set temperature to {value} on {branch}",
    )["versionId"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """With branches of three and two commits, latestPerBranch lists only each branch's newest
    version, branchName lists only that branch's versions, and no filter lists all five.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-list.html
    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-update.html
    """
    client = ctx.client("bedrock-agentcore-control")
    name = ctx.unique_name("bundle_heads_")

    created = client.create_configuration_bundle(
        bundleName=name,
        branchName=_MAIN,
        components={_COMPONENT: {"configuration": {"temperature": 1}}},
        commitMessage="first commit on mainline",
    )
    bundle_id = created["bundleId"]
    ctx.on_cleanup(_gone_ok(lambda bid=bundle_id: client.delete_configuration_bundle(bundleId=bid)))

    main_1 = created["versionId"]
    main_2 = _commit(client, bundle_id, main_1, _MAIN, 2)
    main_3 = _commit(client, bundle_id, main_2, _MAIN, 3)
    # The side branch forks from the first mainline commit, not from the mainline head.
    side_1 = _commit(client, bundle_id, main_1, _SIDE, 11)
    side_2 = _commit(client, bundle_id, side_1, _SIDE, 12)
    every = [main_1, main_2, main_3, side_1, side_2]
    assert len(set(every)) == 5, f"expected five distinct version ids, got {every!r}"

    _settle(client, bundle_id, None, every)

    heads = _settle(client, bundle_id, {"latestPerBranch": True}, [main_3, side_2])
    branch_of = {s["versionId"]: s["lineageMetadata"]["branchName"] for s in heads}
    assert branch_of == {main_3: _MAIN, side_2: _SIDE}, (
        f"expected the heads to sit on {_MAIN!r} and {_SIDE!r}, got {branch_of!r}"
    )
    parent_of = {s["versionId"]: s["lineageMetadata"]["parentVersionIds"] for s in heads}
    assert parent_of == {main_3: [main_2], side_2: [side_1]}, (
        f"expected each head to name its own branch predecessor as parent, got {parent_of!r}"
    )


    _settle(client, bundle_id, {"branchName": _MAIN}, [main_1, main_2, main_3])

    newest = client.get_configuration_bundle(bundleId=bundle_id, branchName=_SIDE)
    assert newest["versionId"] == side_2, (
        f"expected the side branch read to resolve to its head {side_2!r}, got {newest['versionId']!r}"
    )
    value = newest["components"][_COMPONENT]["configuration"]["temperature"]
    assert value == 12, f"expected the side branch head to carry temperature 12, got {value!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
