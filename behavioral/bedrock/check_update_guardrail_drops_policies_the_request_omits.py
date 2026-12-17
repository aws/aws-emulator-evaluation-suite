"""update-guardrail-drops-policies-the-request-omits."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-guardrail-drops-policies-the-request-omits"
GROUP = "update-semantics"
SERVICES = ["bedrock"]

_IN_MSG = "That prompt is not allowed here."
_OUT_MSG = "That reply is not allowed here."


def _teardown(undo, *not_found):
    """A cleanup that returns only on the guardrail's own not-found code and raises otherwise."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _ready(bedrock, guardrail_id, ctx, version="DRAFT"):
    """GetGuardrail for ``version`` once it is READY."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(30.0, (180.0 if left is None else left) - 60.0)
    while True:
        seen = bedrock.get_guardrail(guardrailIdentifier=guardrail_id, guardrailVersion=version)
        if seen["status"] in ("READY", "FAILED"):
            assert seen["status"] == "READY", f"guardrail {version} ended {seen['status']!r}"
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(f"guardrail {version} stayed {seen['status']!r}")
        time.sleep(2)


def _words(got):
    return sorted(w["text"] for w in got.get("wordPolicy", {}).get("words", []))


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateGuardrail replaces the draft's whole configuration: a policy the update omits is removed,
    the submitted one replaces its predecessor, and a version published before keeps the original.
    """
    bedrock = ctx.client("bedrock")
    name = ctx.unique_name("sim2real-grrepl-")
    created = bedrock.create_guardrail(
        name=name,
        description="before the update",
        blockedInputMessaging=_IN_MSG,
        blockedOutputsMessaging=_OUT_MSG,
        topicPolicyConfig={"topicsConfig": [{
            "name": "tidepools",
            "definition": "Questions about creatures living in coastal tide pools.",
            "type": "DENY",
        }]},
        contentPolicyConfig={"filtersConfig": [
            {"type": "INSULTS", "inputStrength": "HIGH", "outputStrength": "HIGH"},
        ]},
        wordPolicyConfig={"wordsConfig": [{"text": "barnacle"}]},
        tags=[{"key": "sim2real", "value": CHECK}],
    )
    gid = created["guardrailId"]
    ctx.on_cleanup(_teardown(lambda: bedrock.delete_guardrail(guardrailIdentifier=gid), "ResourceNotFoundException"))

    before = _ready(bedrock, gid, ctx)
    topics = [t["name"] for t in before.get("topicPolicy", {}).get("topics", [])]
    assert topics == ["tidepools"], f"the created draft lists topics {topics!r}"
    filters = [f["type"] for f in before.get("contentPolicy", {}).get("filters", [])]
    assert filters == ["INSULTS"], f"the created draft lists content filters {filters!r}"
    assert _words(before) == ["barnacle"], f"the created draft lists words {_words(before)!r}"

    snap = bedrock.create_guardrail_version(guardrailIdentifier=gid, description="original policies")
    _ready(bedrock, gid, ctx, snap["version"])

    updated = bedrock.update_guardrail(
        guardrailIdentifier=gid,
        name=name,
        blockedInputMessaging=_IN_MSG,
        blockedOutputsMessaging=_OUT_MSG,
        wordPolicyConfig={"wordsConfig": [{"text": "anemone"}]},
    )
    assert updated["version"] == "DRAFT", f"UpdateGuardrail answered version {updated['version']!r}"

    after = _ready(bedrock, gid, ctx)
    assert "topicPolicy" not in after, f"an update without topicPolicyConfig kept {after.get('topicPolicy')!r}"
    assert "contentPolicy" not in after, (
        f"an update without contentPolicyConfig kept {after.get('contentPolicy')!r}"
    )
    assert _words(after) == ["anemone"], f"after the update the draft lists words {_words(after)!r}"
    assert "description" not in after, f"an update without a description kept {after.get('description')!r}"

    pinned = _ready(bedrock, gid, ctx, snap["version"])
    kept = [t["name"] for t in pinned.get("topicPolicy", {}).get("topics", [])]
    assert kept == ["tidepools"], f"the version published before the update lists topics {kept!r}"
    assert _words(pinned) == ["barnacle"], f"the published version lists words {_words(pinned)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
