"""bundle-update-from-superseded-parent-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "bundle-update-from-superseded-parent-rejected"
GROUP = "versioning"
SERVICES = ["bedrock-agentcore-control"]


def _bundle_safe(ctx, stem: str) -> str:
    """A unique bundle name; bundle names allow letters, digits and underscores only."""
    return ctx.unique_name(stem).replace("-", "_")


def _refusal(fn) -> tuple[str, str, int]:
    """(code, message, HTTP status) of the error ``fn`` raises; a success raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _version_ids(acc, bundle_id: str) -> set[str]:
    seen: set[str] = set()
    kwargs: dict = {"bundleId": bundle_id}
    while True:
        page = acc.list_configuration_bundle_versions(**kwargs)
        seen.update(v["versionId"] for v in page["versions"])
        if not page.get("nextToken"):
            return seen
        kwargs["nextToken"] = page["nextToken"]


def _commit(acc, bundle_id: str, parent: str, level: str, note: str) -> dict:
    return acc.update_configuration_bundle(
        bundleId=bundle_id,
        parentVersionIds=[parent],
        components={"prompt": {"configuration": {"tone": level}}},
        commitMessage=note,
    )


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """On an existing branch the first parent must be that branch's latest version: a commit on a
    superseded version is refused and records nothing, and the same commit on the head succeeds.
    """
    acc = ctx.client("bedrock-agentcore-control")

    base = acc.create_configuration_bundle(
        bundleName=_bundle_safe(ctx, "sim2real-lin-"),
        components={"prompt": {"configuration": {"tone": "plain"}}},
        commitMessage="first",
        tags={"sim2real": CHECK},
    )
    bundle_id, root = base["bundleId"], base["versionId"]
    ctx.on_cleanup(_teardown(
        lambda: acc.delete_configuration_bundle(bundleId=bundle_id), "ResourceNotFoundException"))

    head = _commit(acc, bundle_id, root, "warm", "second")["versionId"]
    assert head != root, f"the second commit reused version id {head!r}"

    code, message, status = _refusal(lambda: _commit(acc, bundle_id, root, "terse", "from old"))
    assert code == "ConflictException", (
        f"committing on a superseded parent gave {code!r} {message!r}"
    )
    assert status == 409, f"the superseded-parent commit answered HTTP {status!r}, not 409"
    rule = "First parent must be latest version on branch 'mainline'. Expected: "
    assert message.startswith(rule) and message.endswith(f", got: {root}"), (
        f"the superseded-parent refusal does not state the branch-head rule: {message!r}"
    )
    assert head in message, f"the superseded-parent refusal does not name the head: {message!r}"

    after_refusal = _version_ids(acc, bundle_id)
    assert after_refusal == {root, head}, (
        f"after the refused commit the bundle lists {len(after_refusal)} version(s), expected 2"
    )
    current = acc.get_configuration_bundle(bundleId=bundle_id)
    assert current["versionId"] == head, "the refused commit moved the bundle's current version"
    assert current["components"]["prompt"]["configuration"] == {"tone": "warm"}, (
        f"the refused commit changed the current content to {current['components']!r}"
    )

    accepted = _commit(acc, bundle_id, head, "terse", "from head")["versionId"]
    assert accepted not in (root, head), f"the commit on the head reused version id {accepted!r}"
    landed = acc.get_configuration_bundle_version(bundleId=bundle_id, versionId=accepted)
    assert landed["components"]["prompt"]["configuration"] == {"tone": "terse"}, (
        f"the accepted commit holds {landed['components']!r}"
    )
    assert landed["lineageMetadata"]["parentVersionIds"] == [head], (
        f"the accepted commit records parents {landed['lineageMetadata'].get('parentVersionIds')!r}"
    )
    assert _version_ids(acc, bundle_id) == {root, head, accepted}, "the accepted commit is not listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
