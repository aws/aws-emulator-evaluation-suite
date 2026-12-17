"""bundle-merge-commit-records-both-parents."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bundle-merge-commit-records-both-parents"
GROUP = "versioning"
SERVICES = ["bedrock-agentcore-control"]


def _bundle_safe(ctx, stem: str) -> str:
    """A unique bundle name; bundle names allow letters, digits and underscores only."""
    return ctx.unique_name(stem).replace("-", "_")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settings(doc: dict) -> dict:
    return doc["components"]["agent"]["configuration"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A merge commit keeps its two parents in order, target head first, joins the first parent's
    branch when it names none, and advances only that branch's head.
    """
    acc = ctx.client("bedrock-agentcore-control")

    made = acc.create_configuration_bundle(
        bundleName=_bundle_safe(ctx, "sim2real-mrg-"),
        components={"agent": {"configuration": {"retries": 1, "cache": False}}},
        commitMessage="base",
        tags={"sim2real": CHECK},
    )
    bundle_id, base = made["bundleId"], made["versionId"]
    ctx.on_cleanup(_teardown(
        lambda: acc.delete_configuration_bundle(bundleId=bundle_id), "ResourceNotFoundException"))

    side = acc.update_configuration_bundle(
        bundleId=bundle_id,
        parentVersionIds=[base],
        branchName="tuning",
        components={"agent": {"configuration": {"retries": 1, "cache": True}}},
        commitMessage="enable cache on tuning",
    )["versionId"]

    merged = acc.update_configuration_bundle(
        bundleId=bundle_id,
        parentVersionIds=[base, side],
        components={"agent": {"configuration": {"retries": 2, "cache": True}}},
        commitMessage="merge tuning",
    )["versionId"]
    assert merged not in (base, side), f"the merge commit reused version id {merged!r}"

    meta = acc.get_configuration_bundle_version(bundleId=bundle_id, versionId=merged)["lineageMetadata"]
    assert meta["parentVersionIds"] == [base, side], (
        f"the merge commit records {len(meta.get('parentVersionIds', []))} parent(s) "
        f"{meta.get('parentVersionIds')!r}, expected the mainline head then the tuning head"
    )
    assert meta["branchName"] == "mainline", (
        f"the merge commit landed on branch {meta.get('branchName')!r}, not its first parent's 'mainline'"
    )

    main_head = acc.get_configuration_bundle(bundleId=bundle_id, branchName="mainline")
    assert main_head["versionId"] == merged, "the mainline head did not advance to the merge commit"
    assert _settings(main_head) == {"retries": 2, "cache": True}, (
        f"the mainline head holds {_settings(main_head)!r}"
    )
    side_head = acc.get_configuration_bundle(bundleId=bundle_id, branchName="tuning")
    assert side_head["versionId"] == side, "merging into mainline moved the tuning branch head"
    assert _settings(side_head) == {"retries": 1, "cache": True}, (
        f"the tuning head holds {_settings(side_head)!r}"
    )
    first = acc.get_configuration_bundle_version(bundleId=bundle_id, versionId=base)
    assert _settings(first) == {"retries": 1, "cache": False}, (
        f"the merge rewrote the base version to {_settings(first)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
