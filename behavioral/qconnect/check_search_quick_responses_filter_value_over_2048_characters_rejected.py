"""search-quick-responses-filter-value-over-2048-characters-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "search-quick-responses-filter-value-over-2048-characters-rejected"
GROUP = "validation"
SERVICES = ["qconnect"]

_FILTER_VALUE_MAX = 2048


_UUID = re.compile(r"[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}")


def _uuid(value, what):
    """``value``, asserted to be the lowercase UUID the service returns as a resource id."""
    assert isinstance(value, str) and _UUID.fullmatch(value), f"the {what} id is {value!r}, expected a UUID"
    return value


def _gone_ok(undo, *codes):
    """Cleanup that runs ``undo`` and tolerates only the resource's own not-found codes."""

    def _go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return _go


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; raises when the call is accepted."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted where a refusal was expected: {answer!r}")


def _wait_for(read, done, budget_s):
    """Re-read until ``done(value)`` holds; raise with the last value when the budget runs out."""
    stop = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"condition not reached within {budget_s}s; last value {value!r}")
        time.sleep(2)


def _hits(qc, kb_id, value):
    """Ids of the quick responses whose name EQUALS ``value``, over every page."""
    ids, token = set(), None
    while True:
        extra = {"nextToken": token} if token else {}
        page = qc.search_quick_responses(
            knowledgeBaseId=kb_id,
            searchExpression={"filters": [{"name": "name", "operator": "EQUALS", "values": [value]}]},
            **extra,
        )
        ids.update(r["quickResponseId"] for r in page["results"])
        token = page.get("nextToken")
        if not token:
            return ids


def _hits_once_indexed(qc, kb_id, value):
    """``_hits``, or an empty set while a new knowledge base's search index is not yet built."""
    try:
        return _hits(qc, kb_id, value)
    except ClientError as exc:
        error = exc.response["Error"]
        if (error["Code"], error.get("Message")) != ("ResourceNotFoundException", "Resource not found for search"):
            raise
        return set()


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """A quick response filter value of 2048 characters is searched (and matches nothing), while
    one of 2049 is refused with ValidationException; the quick response's own name still finds it.
    """
    qc = ctx.client("qconnect")
    kb_id = _uuid(qc.create_knowledge_base(
        name=ctx.unique_name("sim2real-qc-kb-"),
        knowledgeBaseType="QUICK_RESPONSES",
        tags={"sim2real": CHECK},
    )["knowledgeBase"]["knowledgeBaseId"], "knowledge base")
    ctx.on_cleanup(
        _gone_ok(lambda: qc.delete_knowledge_base(knowledgeBaseId=kb_id), "ResourceNotFoundException")
    )
    status = _wait_for(
        lambda: qc.get_knowledge_base(knowledgeBaseId=kb_id)["knowledgeBase"]["status"],
        lambda s: s in ("ACTIVE", "CREATE_FAILED"),
        120,
    )
    assert status == "ACTIVE", f"the knowledge base settled in {status!r}, expected ACTIVE"

    qr_name = ctx.unique_name("sim2real-qc-qr-")
    qr_id = _uuid(qc.create_quick_response(
        knowledgeBaseId=kb_id,
        name=qr_name,
        content={"content": "We have received your return and will refund it within five days."},
        tags={"sim2real": CHECK},
    )["quickResponse"]["quickResponseId"], "quick response")
    ctx.on_cleanup(
        _gone_ok(
            lambda: qc.delete_quick_response(knowledgeBaseId=kb_id, quickResponseId=qr_id),
            "ResourceNotFoundException",
        )
    )

    found = _wait_for(lambda: _hits_once_indexed(qc, kb_id, qr_name), lambda ids: qr_id in ids, 240)
    assert found == {qr_id}, f"filtering on the quick response's own name returned {sorted(found)!r}"

    at_limit = "r" * _FILTER_VALUE_MAX
    missed = _hits(qc, kb_id, at_limit)
    assert missed == set(), f"a {_FILTER_VALUE_MAX}-character name filter matched {sorted(missed)!r}"

    over = "r" * (_FILTER_VALUE_MAX + 1)
    got = _refusal(
        lambda: qc.search_quick_responses(
            knowledgeBaseId=kb_id,
            searchExpression={"filters": [{"name": "name", "operator": "EQUALS", "values": [over]}]},
        )
    )
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '[{over}]' at 'searchExpression.filters.1.member.values' "
        "failed to satisfy constraint: Member must satisfy constraint: [Member must have length less "
        "than or equal to 2048, Member must have length greater than or equal to 1]",
    ), f"a 2049-character filter value gave {got[0]!r}: {got[1][:80]!r}...{got[1][-120:]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
