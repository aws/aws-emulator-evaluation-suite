"""list-configuration-bundle-versions-created-by-name-filter."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-configuration-bundle-versions-created-by-name-filter"
GROUP = "query"
SERVICES = ["bedrock-agentcore-control"]

_AUTHOR = "manual-editor"
_TUNER = "tuning-job"
_UNUSED = "never-a-source"


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListConfigurationBundleVersions with filter.createdByName returns exactly the versions whose
    createdBy source has that name, the other source's versions never leak in, and an unused name
    returns none, while the unfiltered listing still holds all three.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/configuration-bundles-list.html
    """
    acc = ctx.client("bedrock-agentcore-control")
    bundle_name = ctx.unique_name("sim2real_cbsrc_")

    first = acc.create_configuration_bundle(
        bundleName=bundle_name,
        components={"sim2realPrompt": {"configuration": {"temperature": "0.1"}}},
        commitMessage="authored by hand",
        createdBy={"name": _AUTHOR},
        tags={"sim2real": CHECK},
    )
    bundle_id = first["bundleId"]
    ctx.on_cleanup(
        _teardown(lambda: acc.delete_configuration_bundle(bundleId=bundle_id), "ResourceNotFoundException")
    )
    v1 = first["versionId"]

    v2 = acc.update_configuration_bundle(
        bundleId=bundle_id,
        components={"sim2realPrompt": {"configuration": {"temperature": "0.4"}}},
        parentVersionIds=[v1],
        commitMessage="proposed by tuning",
        createdBy={"name": _TUNER},
    )["versionId"]
    v3 = acc.update_configuration_bundle(
        bundleId=bundle_id,
        components={"sim2realPrompt": {"configuration": {"temperature": "0.2"}}},
        parentVersionIds=[v2],
        commitMessage="edited by hand again",
        createdBy={"name": _AUTHOR},
    )["versionId"]
    assert len({v1, v2, v3}) == 3, f"three writes minted versions {[v1, v2, v3]!r}, expected 3 distinct ids"

    everything = _await_ids(acc, bundle_id, None, {v1, v2, v3})
    assert set(everything) == {v1, v2, v3}, (
        f"unfiltered listing holds {sorted(everything)!r}, expected exactly {sorted({v1, v2, v3})!r}"
    )

    by_author = _await_ids(acc, bundle_id, {"createdByName": _AUTHOR}, {v1, v3})
    assert set(by_author) == {v1, v3}, (
        f"createdByName={_AUTHOR!r} returned {sorted(by_author)!r}, expected only {sorted({v1, v3})!r}"
    )
    authors = {vid: s["lineageMetadata"]["createdBy"]["name"] for vid, s in by_author.items()}
    assert set(authors.values()) == {_AUTHOR}, f"filtered summaries name sources {authors!r}, expected {_AUTHOR!r}"

    by_tuner = _await_ids(acc, bundle_id, {"createdByName": _TUNER}, {v2})
    assert set(by_tuner) == {v2}, (
        f"createdByName={_TUNER!r} returned {sorted(by_tuner)!r}, expected only [{v2!r}]"
    )
    tuner_source = by_tuner[v2]["lineageMetadata"]["createdBy"]["name"]
    assert tuner_source == _TUNER, f"the tuning version names source {tuner_source!r}, expected {_TUNER!r}"

    unused = _versions(acc, bundle_id, {"createdByName": _UNUSED})
    assert unused == {}, f"createdByName={_UNUSED!r}, a name no version carries, returned {sorted(unused)!r}"


def _versions(acc, bundle_id, version_filter):
    """Every version summary the listing returns under ``version_filter``, keyed by version id."""
    kwargs = {"bundleId": bundle_id}
    if version_filter is not None:
        kwargs["filter"] = version_filter
    found = {}
    for page in acc.get_paginator("list_configuration_bundle_versions").paginate(**kwargs):
        for summary in page["versions"]:
            found[summary["versionId"]] = summary
    return found


def _await_ids(acc, bundle_id, version_filter, wanted, budget_s=60.0):
    """Poll the listing until every id in ``wanted`` appears, then return the full result."""
    deadline = time.monotonic() + budget_s
    while True:
        found = _versions(acc, bundle_id, version_filter)
        if wanted <= set(found) or time.monotonic() > deadline:
            return found
        time.sleep(2)


def _teardown(undo, *gone_codes):
    """A cleanup that runs ``undo`` and raises on any error but the resource's own not-found."""

    def _run():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return _run


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
