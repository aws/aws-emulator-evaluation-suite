"""list-guardrails-small-pages-concatenate-to-full-list."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-guardrails-small-pages-concatenate-to-full-list"
GROUP = "pagination"
SERVICES = ["bedrock"]

_OWN_COUNT = 3
_PAGE_CAP = 200


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _walk(bedrock, page_size: int) -> tuple[list[str], list[int]]:
    """Every DRAFT guardrail id ListGuardrails returns at ``page_size``, and each page's size."""
    ids: list[str] = []
    sizes: list[int] = []
    token = None
    for _ in range(_PAGE_CAP):
        kwargs = {"maxResults": page_size}
        if token:
            kwargs["nextToken"] = token
        resp = bedrock.list_guardrails(**kwargs)
        batch = resp["guardrails"]
        assert len(batch) <= page_size, (
            f"a page asked for at most {page_size} guardrails but held {len(batch)}"
        )
        ids.extend(g["id"] for g in batch)
        sizes.append(len(batch))
        token = resp.get("nextToken")
        if not token:
            return ids, sizes
    raise AssertionError(f"ListGuardrails still returned a nextToken after {_PAGE_CAP} pages")


def _until_all_listed(bedrock, own: set[str], page_size: int, budget_s: float = 60.0):
    """Walk the list at ``page_size`` until every id in ``own`` appears in one walk."""
    deadline = time.monotonic() + budget_s
    while True:
        ids, sizes = _walk(bedrock, page_size)
        if own <= set(ids):
            return ids, sizes
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget_s}s a walk at maxResults={page_size} still lacked "
                f"{len(own - set(ids))} of the {len(own)} guardrails just created"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListGuardrails at maxResults=1 returns one guardrail on every page but the last, and the
    pages joined hold each created guardrail exactly once, as one maxResults=1000 page does.
    """
    bedrock = ctx.client("bedrock")
    own: dict[str, str] = {}
    for i in range(_OWN_COUNT):
        name = ctx.unique_name(f"sim2real-grpage{i}-")
        created = bedrock.create_guardrail(
            name=name,
            wordPolicyConfig={"wordsConfig": [{"text": f"pagingword{i}"}]},
            blockedInputMessaging="This input is not allowed.",
            blockedOutputsMessaging="This output is not allowed.",
            tags=[{"key": "sim2real", "value": CHECK}],
        )
        gid = created["guardrailId"]
        ctx.on_cleanup(
            _teardown(
                lambda g=gid: bedrock.delete_guardrail(guardrailIdentifier=g),
                "ResourceNotFoundException",
            )
        )
        own[gid] = name

    full_ids, _ = _until_all_listed(bedrock, set(own), page_size=1000)
    paged_ids, paged_sizes = _until_all_listed(bedrock, set(own), page_size=1)

    paged_own = [g for g in paged_ids if g in own]
    full_own = [g for g in full_ids if g in own]
    assert sorted(paged_own) == sorted(own), (
        f"pages of one held the created guardrails {len(paged_own)} times in all "
        f"({len(set(paged_own))} distinct), expected each of the {len(own)} exactly once"
    )
    assert sorted(full_own) == sorted(own), (
        f"one large page held the created guardrails {len(full_own)} times in all, "
        f"expected each of the {len(own)} exactly once"
    )
    assert len(paged_sizes) >= _OWN_COUNT, (
        f"maxResults=1 spread at least {_OWN_COUNT} guardrails over only {len(paged_sizes)} page(s)"
    )
    short = [i for i, n in enumerate(paged_sizes[:-1]) if n != 1]
    assert not short, (
        f"at maxResults=1, {len(short)} page(s) before the last held other than one guardrail: "
        f"sizes {[paged_sizes[i] for i in short]!r}"
    )

    names = {}
    for gid in own:
        got = bedrock.get_guardrail(guardrailIdentifier=gid)
        names[gid] = got["name"]
    assert names == own, f"GetGuardrail names {sorted(names.values())!r} differ from the created names"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
