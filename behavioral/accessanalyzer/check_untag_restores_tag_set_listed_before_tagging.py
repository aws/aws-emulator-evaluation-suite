"""untag-restores-tag-set-listed-before-tagging."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "untag-restores-tag-set-listed-before-tagging"
GROUP = "tagging"
SERVICES = ["accessanalyzer"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tags_become(read, want: dict, budget_s: float) -> dict:
    """Poll ``read()`` until it equals ``want``; raise with the last value when time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = read()
        if seen == want:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"tags read {seen!r}, still not {want!r} after {budget_s:.0f}s")
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control",
      "resource:account-singleton:accessanalyzer-account-analyzer")
def run(ctx) -> None:
    """Untagging exactly the keys TagResource added restores the analyzer's tag set to the one listed
    before tagging, through ListTagsForResource and GetAnalyzer, the create-time tags intact.
    """
    aa = ctx.client("accessanalyzer")
    analyzer = ctx.unique_name("sim2real-aa-tagrestore-")
    created_tags = {"sim2real": CHECK, "cost-centre": "audit-17"}
    arn = aa.create_analyzer(analyzerName=analyzer, type="ACCOUNT", tags=created_tags)["arn"]
    ctx.on_cleanup(_teardown(lambda: aa.delete_analyzer(analyzerName=analyzer),
                             "ResourceNotFoundException"))

    def listed() -> dict:
        return aa.list_tags_for_resource(resourceArn=arn)["tags"]

    def on_analyzer() -> dict:
        return aa.get_analyzer(analyzerName=analyzer)["analyzer"].get("tags", {})

    before = _tags_become(listed, created_tags, 30.0)

    added = {"review-window": "q3", "owner-team": "platform"}
    aa.tag_resource(resourceArn=arn, tags=added)
    _tags_become(listed, {**before, **added}, 30.0)
    _tags_become(on_analyzer, {**before, **added}, 30.0)

    aa.untag_resource(resourceArn=arn, tagKeys=sorted(added))
    restored = _tags_become(listed, before, 30.0)
    assert restored == created_tags, f"ListTagsForResource ended at {restored!r}, began {created_tags!r}"
    via_get = _tags_become(on_analyzer, before, 30.0)
    assert via_get == created_tags, f"GetAnalyzer tags ended at {via_get!r}, began {created_tags!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
