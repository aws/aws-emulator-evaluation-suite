"""bundle-branch-head-and-inherited-branch."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bundle-branch-head-and-inherited-branch"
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


def _listed(acc, bundle_id: str, version_filter: dict) -> dict[str, str]:
    """versionId -> branchName for every version the filtered listing returns."""
    seen: dict[str, str] = {}
    kwargs: dict = {"bundleId": bundle_id, "filter": version_filter}
    while True:
        page = acc.list_configuration_bundle_versions(**kwargs)
        for v in page["versions"]:
            seen[v["versionId"]] = v["lineageMetadata"]["branchName"]
        if not page.get("nextToken"):
            return seen
        kwargs["nextToken"] = page["nextToken"]


def _style(doc: dict) -> str:
    return doc["components"]["reply"]["configuration"]["style"]


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A first version lands on mainline, a commit without a branch name stays on its parent's
    branch, and reads and listings by branch follow each branch's own head.
    """
    acc = ctx.client("bedrock-agentcore-control")

    made = acc.create_configuration_bundle(
        bundleName=_bundle_safe(ctx, "sim2real-brh-"),
        components={"reply": {"configuration": {"style": "formal"}}},
        commitMessage="trunk start",
        tags={"sim2real": CHECK},
    )
    bundle_id, trunk = made["bundleId"], made["versionId"]
    ctx.on_cleanup(_teardown(
        lambda: acc.delete_configuration_bundle(bundleId=bundle_id), "ResourceNotFoundException"))

    fork = acc.update_configuration_bundle(
        bundleId=bundle_id,
        parentVersionIds=[trunk],
        branchName="trial",
        components={"reply": {"configuration": {"style": "casual"}}},
        commitMessage="fork to trial",
    )["versionId"]
    follow = acc.update_configuration_bundle(
        bundleId=bundle_id,
        parentVersionIds=[fork],
        components={"reply": {"configuration": {"style": "playful"}}},
        commitMessage="continue without naming a branch",
    )["versionId"]
    assert len({trunk, fork, follow}) == 3, "the three commits did not get three distinct version ids"

    root_meta = acc.get_configuration_bundle_version(bundleId=bundle_id, versionId=trunk)
    assert root_meta["lineageMetadata"]["branchName"] == "mainline", (
        f"the first version sits on branch {root_meta['lineageMetadata'].get('branchName')!r}"
    )
    follow_meta = acc.get_configuration_bundle_version(bundleId=bundle_id, versionId=follow)
    assert follow_meta["lineageMetadata"]["branchName"] == "trial", (
        f"a commit with no branch name landed on {follow_meta['lineageMetadata'].get('branchName')!r}, "
        "not its parent's branch 'trial'"
    )
    assert follow_meta["lineageMetadata"]["parentVersionIds"] == [fork], (
        f"the follow-up commit records parents {follow_meta['lineageMetadata'].get('parentVersionIds')!r}"
    )

    trial_head = acc.get_configuration_bundle(bundleId=bundle_id, branchName="trial")
    assert (trial_head["versionId"], _style(trial_head)) == (follow, "playful"), (
        f"the trial head read returned style {_style(trial_head)!r}, expected the follow-up commit"
    )
    main_head = acc.get_configuration_bundle(bundleId=bundle_id, branchName="mainline")
    assert (main_head["versionId"], _style(main_head)) == (trunk, "formal"), (
        f"the mainline head read returned style {_style(main_head)!r}, expected the first version"
    )

    on_trial = _listed(acc, bundle_id, {"branchName": "trial"})
    assert on_trial == {fork: "trial", follow: "trial"}, (
        f"the trial branch listing returned {sorted(on_trial.values())!r} for {len(on_trial)} version(s)"
    )
    heads = _listed(acc, bundle_id, {"latestPerBranch": True})
    assert heads == {trunk: "mainline", follow: "trial"}, (
        f"latest-per-branch listed {len(heads)} version(s) on branches {sorted(heads.values())!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
