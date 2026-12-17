"""list-configuration-bundle-versions-omits-next-token-on-last-page."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-configuration-bundle-versions-omits-next-token-on-last-page"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore-control"]

_COMPONENT = "pagingProbe"


def _bundle_name(ctx) -> str:
    """A unique bundle name in the bundle grammar, which admits letters, digits and underscores."""
    return ctx.unique_name("sim2real_paging_").replace("-", "_")[:90]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ids(page) -> list:
    return [v["versionId"] for v in page["versions"]]


def _await_history(ctx, control, bundle_id, written: list) -> None:
    """Wait, to a bounded deadline, until one full listing shows every written version."""
    remaining = ctx.time_left()
    budget_s = 60.0 if remaining is None else max(5.0, min(60.0, remaining - 15.0))
    give_up = time.monotonic() + budget_s
    while True:
        seen = {
            v["versionId"]
            for page in control.get_paginator("list_configuration_bundle_versions").paginate(
                bundleId=bundle_id
            )
            for v in page["versions"]
        }
        if set(written) <= seen:
            return
        if time.monotonic() > give_up:
            raise AssertionError(
                f"{len(set(written) - seen)} of {len(written)} written versions were not listed "
                f"within {budget_s:.0f}s"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListConfigurationBundleVersions returns nextToken while versions remain and omits it on the
    page that ends the history, so two pages of a three-version bundle return each version once.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_ListConfigurationBundleVersions.html
    """
    control = ctx.client("bedrock-agentcore-control")

    created = control.create_configuration_bundle(
        bundleName=_bundle_name(ctx),
        components={_COMPONENT: {"configuration": {"revision": 1}}},
        commitMessage="revision one",
        tags={"sim2real": CHECK},
    )
    bundle_id = created["bundleId"]
    ctx.on_cleanup(
        _teardown(
            lambda: control.delete_configuration_bundle(bundleId=bundle_id),
            "ResourceNotFoundException",
        )
    )
    written = [created["versionId"]]
    for revision in (2, 3):
        written.append(
            control.update_configuration_bundle(
                bundleId=bundle_id,
                components={_COMPONENT: {"configuration": {"revision": revision}}},
                parentVersionIds=[written[-1]],
                commitMessage=f"revision {revision}",
            )["versionId"]
        )
    assert len(set(written)) == 3, f"expected three distinct version ids, got {written!r}"
    _await_history(ctx, control, bundle_id, written)

    first = control.list_configuration_bundle_versions(bundleId=bundle_id, maxResults=2)
    assert len(first["versions"]) == 2, (
        f"maxResults=2 over three versions returned {len(first['versions'])} versions, expected 2"
    )
    token = first.get("nextToken")
    assert isinstance(token, str) and token, (
        f"the first of two pages carried nextToken {token!r}, expected a non-empty token"
    )

    last = control.list_configuration_bundle_versions(
        bundleId=bundle_id, maxResults=2, nextToken=token
    )
    assert len(last["versions"]) == 1, (
        f"the second page returned {len(last['versions'])} versions, expected the remaining 1"
    )
    assert "nextToken" not in last, (
        f"the page that ends the history still carried nextToken {last.get('nextToken')!r}"
    )

    paged = _ids(first) + _ids(last)
    assert sorted(paged) == sorted(written), (
        f"the two pages returned {sorted(paged)!r}, expected each written version once: "
        f"{sorted(written)!r}"
    )

    whole = control.list_configuration_bundle_versions(bundleId=bundle_id, maxResults=100)
    assert sorted(_ids(whole)) == sorted(written), (
        f"one page of up to 100 returned {sorted(_ids(whole))!r}, expected {sorted(written)!r}"
    )
    assert "nextToken" not in whole, (
        f"a single page holding the whole history carried nextToken {whole.get('nextToken')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
