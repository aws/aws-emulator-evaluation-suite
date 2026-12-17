"""list-guardrails-account-listing-pages-by-max-results."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-guardrails-account-listing-pages-by-max-results"
GROUP = "pagination"
SERVICES = ["bedrock"]

_PAGE = 2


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


def _settled(bedrock, guardrail_id, ctx):
    """Poll the guardrail's draft until it is READY."""
    left = ctx.time_left()
    deadline = time.monotonic() + max(30.0, (180.0 if left is None else left) - 60.0)
    while True:
        seen = bedrock.get_guardrail(guardrailIdentifier=guardrail_id)
        if seen["status"] in ("READY", "FAILED"):
            assert seen["status"] == "READY", f"guardrail draft ended {seen['status']!r}"
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"guardrail draft stayed {seen['status']!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListGuardrails without an identifier pages the account's drafts exactly maxResults at a time,
    with a nextToken while more remain, and the walk lists each of three new guardrails exactly once.
    """
    bedrock = ctx.client("bedrock")
    own = {}
    for n in range(3):
        name = ctx.unique_name(f"sim2real-gracct{n}-")
        made = bedrock.create_guardrail(
            name=name,
            blockedInputMessaging="Prompt declined.",
            blockedOutputsMessaging="Answer declined.",
            topicPolicyConfig={"topicsConfig": [{
                "name": f"orchards{n}",
                "definition": "Questions about growing fruit trees in orchards.",
                "type": "DENY",
            }]},
            tags=[{"key": "sim2real", "value": CHECK}],
        )
        gid = made["guardrailId"]
        ctx.on_cleanup(_teardown(
            lambda g=gid: bedrock.delete_guardrail(guardrailIdentifier=g), "ResourceNotFoundException"
        ))
        own[gid] = name
    for gid in own:
        _settled(bedrock, gid, ctx)

    seen_ids = []
    sizes = []
    tokens = set()
    token = None
    while True:
        kwargs = {"maxResults": _PAGE}
        if token:
            kwargs["nextToken"] = token
        page = bedrock.list_guardrails(**kwargs)
        sizes.append(len(page["guardrails"]))
        seen_ids.extend(g["id"] for g in page["guardrails"])
        for g in page["guardrails"]:
            if g["id"] in own:
                assert g["version"] == "DRAFT", f"an unscoped listing returned version {g['version']!r}"
                assert g["name"] == own[g["id"]], f"listed name {g['name']!r} != created {own[g['id']]!r}"
        token = page.get("nextToken")
        if not token:
            break
        assert token not in tokens, f"page {len(sizes)} handed back a nextToken an earlier page already gave"
        tokens.add(token)

    assert len(sizes) >= 2, f"three guardrails at maxResults={_PAGE} fit one page of {sizes!r}"
    short = [n for n in sizes[:-1] if n != _PAGE]
    assert not short, f"pages before the last that do not hold exactly maxResults={_PAGE}: {sizes!r}"
    assert sizes[-1] <= _PAGE, f"the last page holds {sizes[-1]} guardrails, more than maxResults={_PAGE}"
    for gid in own:
        count = seen_ids.count(gid)
        assert count == 1, f"an own guardrail was listed {count} times across the walk, expected once"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
