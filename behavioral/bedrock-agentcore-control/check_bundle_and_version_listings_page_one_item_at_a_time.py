"""bundle-and-version-listings-page-one-item-at-a-time."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bundle-and-version-listings-page-one-item-at-a-time"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore-control"]

_COMPONENT = "retrievalSettings"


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


def _new_bundle(ctx, client, label):
    created = client.create_configuration_bundle(
        bundleName=ctx.unique_name(f"bundle_{label}_"),
        components={_COMPONENT: {"configuration": {"topK": 1}}},
        commitMessage="initial retrieval settings",
    )
    bundle_id = created["bundleId"]
    ctx.on_cleanup(_gone_ok(lambda bid=bundle_id: client.delete_configuration_bundle(bundleId=bid)))
    return bundle_id, created["versionId"]


def _walk_versions(client, bundle_id, size):
    """Every page of the version listing at ``size`` per page, as a list of id lists."""
    pages = []
    token = None
    for _ in range(20):
        kwargs = {"bundleId": bundle_id, "maxResults": size}
        if token:
            kwargs["nextToken"] = token
        page = client.list_configuration_bundle_versions(**kwargs)
        pages.append([v["versionId"] for v in page["versions"]])
        token = page.get("nextToken")
        if not token:
            return pages
    raise AssertionError(f"version listing at maxResults={size} still paging after 20 pages")


def _find_bundles(client, wanted):
    """The ids of ``wanted`` found walking the bundle listing at 100 per page, stopping once all are seen."""
    seen = set()
    token = None
    for _ in range(50):
        kwargs = {"nextToken": token} if token else {}
        page = client.list_configuration_bundles(maxResults=100, **kwargs)
        seen.update(b["bundleId"] for b in page["bundles"] if b["bundleId"] in wanted)
        token = page.get("nextToken")
        if seen == wanted or not token:
            return seen
    raise AssertionError("bundle listing at maxResults=100 still paging after 50 pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """At maxResults=1 the version listing hands out one version per page and, by nextToken, every
    version once; the bundle listing pages one bundle at a time, and both created bundles are listed.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-list.html
    """
    client = ctx.client("bedrock-agentcore-control")

    first_id, base = _new_bundle(ctx, client, "pagea")
    second_id, _ = _new_bundle(ctx, client, "pageb")

    chain = [base]
    for topk in (2, 3):
        chain.append(
            client.update_configuration_bundle(
                bundleId=first_id,
                parentVersionIds=[chain[-1]],
                components={_COMPONENT: {"configuration": {"topK": topk}}},
                commitMessage=f"raise topK to {topk}",
            )["versionId"]
        )

    deadline = time.monotonic() + 60
    while True:
        whole = _walk_versions(client, first_id, 100)
        if sorted(sum(whole, [])) == sorted(chain):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"expected versions {sorted(chain)!r} listed, got {whole!r}")
        time.sleep(2)

    pages = _walk_versions(client, first_id, 1)
    sizes = [len(p) for p in pages]
    assert all(n <= 1 for n in sizes), f"expected at most one version per page, got sizes {sizes!r}"
    flat = sum(pages, [])
    assert len(flat) == len(set(flat)), f"expected no version on two pages, got {flat!r}"
    assert sorted(flat) == sorted(chain), (
        f"expected paging to reach exactly {sorted(chain)!r}, got {sorted(flat)!r}"
    )

    ours = {first_id, second_id}
    deadline = time.monotonic() + 60
    while True:
        missing = ours - _find_bundles(client, ours)
        if not missing:
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"expected both created bundles listed, {len(missing)} missing")
        time.sleep(2)

    first_page = client.list_configuration_bundles(maxResults=1)
    assert len(first_page["bundles"]) == 1, (
        f"expected one bundle on a maxResults=1 page, got {len(first_page['bundles'])}"
    )
    assert first_page.get("nextToken"), (
        "expected a nextToken after one bundle while at least two bundles exist, got none"
    )
    second_page = client.list_configuration_bundles(
        maxResults=1, nextToken=first_page["nextToken"]
    )
    assert len(second_page["bundles"]) == 1, (
        f"expected one bundle on the second maxResults=1 page, got {len(second_page['bundles'])}"
    )
    assert second_page["bundles"][0]["bundleId"] != first_page["bundles"][0]["bundleId"], (
        "expected the second maxResults=1 page to hold a different bundle than the first"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
