"""search-quick-responses-foreign-next-token-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-quick-responses-foreign-next-token-rejected"
GROUP = "pagination"
SERVICES = ["wisdom"]

_UUID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the listed not-found codes count as already deleted."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _id(value, what: str) -> str:
    """``value`` once it has the documented Wisdom UUID shape; fail naming ``what`` otherwise."""
    assert isinstance(value, str) and _UUID.fullmatch(value), f"{what} is not a UUID: {value!r}"
    return value


def _until(probe, accept, *, what: str, budget_s: float):
    """Call ``probe`` until ``accept`` holds for its answer; raise naming ``what`` on expiry."""
    deadline = time.monotonic() + budget_s
    while True:
        answer = probe()
        if accept(answer):
            return answer
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget_s:.0f}s; last answer {answer!r}")
        time.sleep(2)


def _refused(call):
    """``(code, message)`` of the ClientError ``call`` raises; an accepted call fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was accepted where a refusal was expected: {answer!r}")


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """SearchQuickResponses continues a search from the nextToken it issued, but refuses a token it
    never issued with ValidationException; the same search from its first page still answers.
    """
    left = ctx.time_left()
    left = 600.0 if left is None else left
    wisdom = ctx.client("wisdom")
    kb_id = wisdom.create_knowledge_base(
        name=ctx.unique_name("sim2real-qr-token-"),
        knowledgeBaseType="QUICK_RESPONSES",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"]
    ctx.on_cleanup(_teardown(lambda: wisdom.delete_knowledge_base(knowledgeBaseId=kb_id),
                             "ResourceNotFoundException"))
    _id(kb_id, "knowledgeBaseId")

    stem = ctx.unique_name("tk").replace("-", "")[:16].lower()
    ids = set()
    for n in range(2):
        qid = wisdom.create_quick_response(
            knowledgeBaseId=kb_id, name=f"{stem}-greeting{n}",
            content={"content": f"Greeting {n}: thanks for waiting, I am looking into it."},
            tags={"sim2real": CHECK},
        )["quickResponse"]["quickResponseId"]
        ctx.on_cleanup(_teardown(
            lambda q=qid: wisdom.delete_quick_response(knowledgeBaseId=kb_id, quickResponseId=q),
            "ResourceNotFoundException"))
        ids.add(_id(qid, "quickResponseId"))
    assert len(ids) == 2, f"two CreateQuickResponse calls returned {len(ids)} distinct quickResponseIds"

    query = {"queries": [{"name": "name", "values": [stem], "operator": "CONTAINS_AND_PREFIX"}]}

    def page(**extra):
        return wisdom.search_quick_responses(knowledgeBaseId=kb_id, searchExpression=query,
                                             maxResults=1, **extra)

    def ready():
        try:
            return {h["quickResponseId"] for h in wisdom.search_quick_responses(
                knowledgeBaseId=kb_id, searchExpression=query, maxResults=100)["results"]}
        except ClientError as exc:
            # The search index of a new quick-response knowledge base answers not-found until it exists.
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return set()
            raise

    _until(ready, lambda found: found == ids, what="both quick responses searchable",
           budget_s=min(240.0, left / 2))

    first = page()
    token = first.get("nextToken")
    assert isinstance(token, str) and 1 <= len(token) <= 4096, (
        f"a one-per-page search over two matches issued no usable nextToken: {token!r}")
    second = page(nextToken=token)
    walked = {h["quickResponseId"] for h in first["results"] + second["results"]}
    assert walked == ids, f"the issued token led to {len(walked)} distinct matches over two pages, wanted 2"

    got = _refused(lambda: page(nextToken="c2ltMnJlYWwtbm90LWEtcmVhbC1wYWdl"))
    assert got == ("ValidationException", "Invalid parameter"), (
        f"a nextToken the search never issued was answered {got!r}")

    again = page()
    assert len(again["results"]) == 1 and again["results"][0]["quickResponseId"] in ids, (
        f"the first page after the refusal held {len(again['results'])} of the written responses")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
