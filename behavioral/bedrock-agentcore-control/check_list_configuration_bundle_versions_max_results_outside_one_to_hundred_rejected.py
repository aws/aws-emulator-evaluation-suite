"""list-configuration-bundle-versions-max-results-outside-one-to-hundred-rejected."""
from __future__ import annotations

import time

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-configuration-bundle-versions-max-results-outside-one-to-hundred-rejected"
GROUP = "configuration-bundles"
SERVICES = ["bedrock-agentcore-control"]

_COMPONENT = "pagingProbeComponent"
_RANGE_MSG = "1 validation error detected: Value at 'maxResults' failed to satisfy constraint: "


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _walk(control, bundle_id: str, page_size: int) -> list[list[str]]:
    """Every page of version ids ListConfigurationBundleVersions returns at ``page_size``."""
    pages: list[list[str]] = []
    token = None
    for _ in range(20):
        kwargs = {"bundleId": bundle_id, "maxResults": page_size}
        if token:
            kwargs["nextToken"] = token
        resp = control.list_configuration_bundle_versions(**kwargs)
        pages.append([v["versionId"] for v in resp["versions"]])
        token = resp.get("nextToken")
        if not token:
            return pages
    raise AssertionError(f"paging at maxResults={page_size} did not end within 20 pages: {pages!r}")


def _settle(read, ok, *, budget_s: float = 60.0):
    """Poll ``read()`` until ``ok`` holds for its value, returning that value; raise on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(
                f"the read still held {len(value)} item(s), not the expected ones, after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ListConfigurationBundleVersions on a live three-version bundle refuses maxResults 0 and 101,
    while 1 pages through every version one at a time and 100 returns them all in one page.
    """
    control = ctx.client("bedrock-agentcore-control")
    unvalidated = ctx.client("bedrock-agentcore-control", config=Config(parameter_validation=False))
    bundle_name = ctx.unique_name("sim2real_pg_").replace("-", "_")

    created = control.create_configuration_bundle(
        bundleName=bundle_name,
        components={_COMPONENT: {"configuration": {"step": 1}}},
        commitMessage="first",
        tags={"sim2real": CHECK},
    )
    bundle_id = created["bundleId"]
    ctx.on_cleanup(_teardown(
        lambda: control.delete_configuration_bundle(bundleId=bundle_id),
        "ResourceNotFoundException",
    ))

    written = [created["versionId"]]
    for step in (2, 3):
        resp = control.update_configuration_bundle(
            bundleId=bundle_id,
            components={_COMPONENT: {"configuration": {"step": step}}},
            parentVersionIds=[written[-1]],
            commitMessage=f"step {step}",
        )
        written.append(resp["versionId"])
    assert len(set(written)) == 3, f"three writes minted {len(set(written))} distinct version ids"

    whole = _settle(lambda: _walk(control, bundle_id, 100),
                    lambda pages: sorted(v for p in pages for v in p) == sorted(written))
    assert len(whole) == 1 and sorted(whole[0]) == sorted(written), (
        f"maxResults=100 returned pages of sizes {[len(p) for p in whole]!r}, "
        f"expected one page holding the 3 written versions"
    )

    single = _walk(control, bundle_id, 1)
    assert all(len(p) <= 1 for p in single), (
        f"maxResults=1 returned a page of more than one version: sizes {[len(p) for p in single]!r}"
    )
    seen = [v for p in single for v in p]
    assert sorted(seen) == sorted(written), (
        f"paging at maxResults=1 yielded {len(seen)} ids ({len(set(seen))} distinct) "
        f"that differ from the 3 written versions"
    )

    low = _refusal(lambda: unvalidated.list_configuration_bundle_versions(
        bundleId=bundle_id, maxResults=0))
    assert low == ("ValidationException",
                   _RANGE_MSG + "Member must have value greater than or equal to 1"), (
        f"maxResults=0 on a live bundle was answered {low!r}"
    )
    high = _refusal(lambda: unvalidated.list_configuration_bundle_versions(
        bundleId=bundle_id, maxResults=101))
    assert high == ("ValidationException",
                    _RANGE_MSG + "Member must have value less than or equal to 100"), (
        f"maxResults=101 on a live bundle was answered {high!r}"
    )

    after = _walk(control, bundle_id, 100)
    assert sorted(after[0]) == sorted(written), (
        f"after the refused lists the bundle lists {len(after[0])} versions, expected the 3 written"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
