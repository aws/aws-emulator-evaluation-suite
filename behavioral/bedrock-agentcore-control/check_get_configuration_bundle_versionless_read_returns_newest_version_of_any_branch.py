"""get-configuration-bundle-versionless-read-returns-newest-version-of-any-branch."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-configuration-bundle-versionless-read-returns-newest-version-of-any-branch"
GROUP = "versioning"
SERVICES = ["bedrock-agentcore-control"]

_COMPONENT = "sim2realPromptSettings"
_SIDE = "experiment/tone"
_BUNDLE_ID = re.compile(r"^[a-zA-Z][a-zA-Z0-9-_]{0,99}-[a-zA-Z0-9]{10}$")
_VERSION_ID = re.compile(r"^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$")


def _bundle_name(ctx) -> str:
    """A unique bundle name that keeps to letters, digits and underscores."""
    raw = ctx.unique_name("sim2real_branchread_")
    return "".join(c if c.isalnum() else "_" for c in raw)[:90]


def _components(label: str) -> dict:
    return {_COMPONENT: {"configuration": {"tone": label}}}


def _version(value) -> str:
    """value, once it has the model's ConfigurationBundleVersion shape."""
    assert isinstance(value, str) and _VERSION_ID.match(value), (
        f"versionId is not a lowercase UUID ({len(str(value))} chars)"
    )
    return value


def _seen(resp) -> tuple:
    """(tone, lineage branch) a read reports."""
    return resp["components"][_COMPONENT]["configuration"]["tone"], resp["lineageMetadata"]["branchName"]


def _drop_bundle(client, bundle_id):
    def undo() -> None:
        try:
            client.delete_configuration_bundle(bundleId=bundle_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise

    return undo


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """GetConfigurationBundle without a branch returns the bundle's newest version on whichever
    branch made it, while naming a branch returns that branch's newest; each branch moves alone.
    """
    client = ctx.client("bedrock-agentcore-control")
    created = client.create_configuration_bundle(
        bundleName=_bundle_name(ctx),
        components=_components("main-first"),
        commitMessage="mainline seed",
        tags={"sim2real": CHECK},
    )
    bundle_id = created["bundleId"]
    ctx.on_cleanup(_drop_bundle(client, bundle_id))
    assert _BUNDLE_ID.match(bundle_id), f"bundleId does not match the model pattern ({len(bundle_id)} chars)"
    root = _version(created["versionId"])

    side_first = _version(
        client.update_configuration_bundle(
            bundleId=bundle_id,
            components=_components("side-first"),
            parentVersionIds=[root],
            branchName=_SIDE,
            commitMessage="branch off mainline",
        )["versionId"]
    )

    plain = client.get_configuration_bundle(bundleId=bundle_id)
    assert plain["versionId"] == side_first, "a read with no branch did not return the newest version"
    assert _seen(plain) == ("side-first", _SIDE), f"read with no branch reported {_seen(plain)!r}"

    main_read = client.get_configuration_bundle(bundleId=bundle_id, branchName="mainline")
    assert main_read["versionId"] == root, "a read naming mainline did not return the mainline seed"
    assert _seen(main_read) == ("main-first", "mainline"), f"mainline read reported {_seen(main_read)!r}"
    assert main_read["lineageMetadata"]["parentVersionIds"] == [], "the seed version names a parent"

    # No branchName: the new version inherits its parent's branch, so mainline advances.
    main_second = _version(
        client.update_configuration_bundle(
            bundleId=bundle_id,
            components=_components("main-second"),
            parentVersionIds=[root],
            commitMessage="advance mainline",
        )["versionId"]
    )

    plain = client.get_configuration_bundle(bundleId=bundle_id)
    assert plain["versionId"] == main_second, "read with no branch did not follow the newer mainline"
    assert _seen(plain) == ("main-second", "mainline"), f"read with no branch reported {_seen(plain)!r}"

    side_read = client.get_configuration_bundle(bundleId=bundle_id, branchName=_SIDE)
    assert side_read["versionId"] == side_first, "advancing mainline moved the other branch"
    assert _seen(side_read) == ("side-first", _SIDE), f"side branch read reported {_seen(side_read)!r}"
    assert side_read["lineageMetadata"]["parentVersionIds"] == [root], (
        "the side version should name the mainline seed as its only parent"
    )

    side_second = _version(
        client.update_configuration_bundle(
            bundleId=bundle_id,
            components=_components("side-second"),
            parentVersionIds=[side_first],
            commitMessage="advance side branch",
        )["versionId"]
    )

    plain = client.get_configuration_bundle(bundleId=bundle_id)
    assert plain["versionId"] == side_second, "read with no branch did not follow the newer side tip"
    assert _seen(plain) == ("side-second", _SIDE), f"read with no branch reported {_seen(plain)!r}"
    main_read = client.get_configuration_bundle(bundleId=bundle_id, branchName="mainline")
    assert main_read["versionId"] == main_second, "advancing the side branch moved mainline"

    tips = client.list_configuration_bundle_versions(
        bundleId=bundle_id, filter={"latestPerBranch": True}
    )["versions"]
    by_branch = {v["lineageMetadata"]["branchName"]: v["versionId"] for v in tips}
    assert by_branch == {"mainline": main_second, _SIDE: side_second}, (
        f"latest-per-branch listing named branches {sorted(by_branch)!r}; "
        f"mainline tip matched: {by_branch.get('mainline') == main_second}, "
        f"side tip matched: {by_branch.get(_SIDE) == side_second}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
