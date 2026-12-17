"""list-configuration-bundles-last-page-omits-next-token."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-configuration-bundles-last-page-omits-next-token"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore-control"]


def _gone_ok(undo, *gone):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return run_undo


def _walk(ac, page_size):
    """Every page ListConfigurationBundles returns at ``page_size``, following nextToken to the end."""
    pages = []
    token = None
    for _ in range(200):
        kwargs = {"maxResults": page_size}
        if token is not None:
            kwargs["nextToken"] = token
        page = ac.list_configuration_bundles(**kwargs)
        page.pop("ResponseMetadata", None)
        pages.append(page)
        token = page.get("nextToken")
        if token is None:
            return pages
    raise AssertionError("ListConfigurationBundles kept returning nextToken for 200 pages")


def _ids(pages):
    return [b["bundleId"] for p in pages for b in p["bundles"]]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Paging ListConfigurationBundles one bundle at a time: every page but the last carries a
    nextToken, the last omits the field, and the walk visits each of the caller's bundles once.
    """
    ac = ctx.client("bedrock-agentcore-control")
    stem = "".join(ch if ch.isalnum() else "_" for ch in ctx.unique_name("sim2real_pg_"))[:60]

    own = []
    for suffix in ("first", "second"):
        made = ac.create_configuration_bundle(
            bundleName=f"{stem}_{suffix}",
            components={"pagingProbe": {"configuration": {"slot": suffix}}},
            tags={"sim2real": CHECK},
        )
        bundle_id = made["bundleId"]
        ctx.on_cleanup(_gone_ok(
            lambda bid=bundle_id: ac.delete_configuration_bundle(bundleId=bid),
            "ResourceNotFoundException",
        ))
        own.append(bundle_id)

    # A listing reflects new bundles eventually; walk again until both are visible.
    deadline = time.monotonic() + 120
    while True:
        pages = _walk(ac, 1)
        seen = _ids(pages)
        if all(b in seen for b in own) or time.monotonic() > deadline:
            break
        time.sleep(2)

    assert all(b in seen for b in own), (
        f"a full walk at page size 1 found {sum(b in seen for b in own)} of the 2 bundles just created"
    )
    for b in own:
        assert seen.count(b) == 1, f"a bundle appeared {seen.count(b)} times in one walk"
    assert len(pages) >= 2, f"at least two bundles exist but the walk had {len(pages)} page(s)"
    sizes = {len(p["bundles"]) for p in pages[:-1]}
    assert sizes == {1}, f"pages before the last held {sorted(sizes)} bundles at maxResults=1"
    for i, page in enumerate(pages[:-1]):
        token = page.get("nextToken")
        assert isinstance(token, str) and token, f"page {i} of {len(pages)} had nextToken {token!r}"
    last = pages[-1]
    assert "nextToken" not in last, f"the last page still carries nextToken {last.get('nextToken')!r}"
    assert len(last["bundles"]) <= 1, f"the last page held {len(last['bundles'])} bundles at maxResults=1"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
