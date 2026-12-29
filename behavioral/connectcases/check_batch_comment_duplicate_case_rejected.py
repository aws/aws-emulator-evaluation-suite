"""batch-comment-duplicate-case-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'batch-comment-duplicate-case-rejected'
GROUP = 'related-items'
SERVICES = ['connectcases']

_REFUSED_BODY = "note sent to one case twice"
_SHARED_BODY = "note shared by two cases"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, quoting it."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the batch to be refused, but it was accepted: {result!r}")


def _cap(ctx, wanted: float) -> float:
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 60.0))


def _comments(cases, domain_id: str, case_id: str) -> list[tuple[str, str]]:
    """Every comment on one case as (relatedItemId, body), across all pages."""
    found, token = [], None
    while True:
        kwargs = {"domainId": domain_id, "caseId": case_id, "filters": [{"comment": {}}]}
        if token:
            kwargs["nextToken"] = token
        page = cases.search_related_items(**kwargs)
        for item in page.get("relatedItems", []):
            found.append((item["relatedItemId"], item["content"]["comment"]["body"]))
        token = page.get("nextToken")
        if not token:
            return found


def _until_listed(ctx, cases, domain_id: str, case_id: str, item_id: str) -> float:
    """Poll the case's comment search until ``item_id`` appears; return the seconds it took."""
    start = time.monotonic()
    deadline = start + _cap(ctx, 180.0)
    while True:
        if any(i == item_id for i, _ in _comments(cases, domain_id, case_id)):
            return time.monotonic() - start
        if time.monotonic() > deadline:
            raise AssertionError(
                f"comment {item_id!r} never appeared in the related-item search of its case"
            )
        time.sleep(2)


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:data-plane", "plane:data", "dp:api")
def run(ctx) -> None:
    """A comment batch naming one case twice is refused whole and attaches nothing, while the
    same comment batched over two distinct cases is attached to, and searchable on, each case.
    """
    cases = ctx.client("connectcases")

    domain_id = cases.create_domain(name=ctx.unique_name("sim2real-behav-ccbat-"))["domainId"]
    ctx.on_cleanup(_teardown(lambda d=domain_id: cases.delete_domain(domainId=d),
                             "ResourceNotFoundException"))
    deadline = time.monotonic() + _cap(ctx, 120.0)
    while True:
        status = cases.get_domain(domainId=domain_id)["domainStatus"]
        if status != "CreationInProgress":
            break
        assert time.monotonic() < deadline, f"domain stayed {status!r} past its wait"
        time.sleep(2)
    assert status == "Active", f"domain reached {status!r}, expected 'Active'"

    template_id = cases.create_template(
        domainId=domain_id, name=ctx.unique_name("sim2real-behav-ccbat-tpl-"), status="Active"
    )["templateId"]
    ctx.on_cleanup(_teardown(
        lambda d=domain_id, t=template_id: cases.delete_template(domainId=d, templateId=t),
        "ResourceNotFoundException"))

    case_ids = []
    for label in ("first", "second"):
        case_id = cases.create_case(
            domainId=domain_id, templateId=template_id,
            fields=[{"id": "title", "value": {"stringValue": f"{label} batch target"}}],
        )["caseId"]
        ctx.on_cleanup(_teardown(
            lambda d=domain_id, c=case_id: cases.delete_case(domainId=d, caseId=c),
            "ResourceNotFoundException"))
        case_ids.append(case_id)
    first, second = case_ids

    code, message = _refusal(lambda: cases.batch_create_related_item(
        domainId=domain_id,
        cases=[{"caseIdentifier": {"caseId": first}}, {"caseIdentifier": {"caseId": first}}],
        content={"comment": {"body": _REFUSED_BODY, "contentType": "Text/Plain"}},
    ))
    assert code == "ValidationException", f"duplicate case ids were refused with {code!r}"
    assert message == f"Duplicate caseId found: {first}.", (
        f"duplicate case ids were refused with message {message!r}"
    )

    shared = cases.batch_create_related_item(
        domainId=domain_id,
        cases=[{"caseIdentifier": {"caseId": first}}, {"caseIdentifier": {"caseId": second}}],
        content={"comment": {"body": _SHARED_BODY, "contentType": "Text/Plain"}},
    )
    assert shared["failedItems"] == [], f"the two-case batch reported failures {shared['failedItems']!r}"
    item_by_case = {e["caseIdentifier"]["caseId"]: e["relatedItemId"] for e in shared["successfulItems"]}
    assert set(item_by_case) == {first, second}, (
        f"the two-case batch succeeded for {len(item_by_case)} distinct case(s), expected both"
    )
    assert item_by_case[first] != item_by_case[second], "both cases were given the same related item id"

    latency = max(_until_listed(ctx, cases, domain_id, c, item_by_case[c]) for c in (first, second))

    window = _cap(ctx, max(10.0, 3 * latency))
    end = time.monotonic() + window
    while True:
        for case_id in (first, second):
            got = _comments(cases, domain_id, case_id)
            assert [b for _, b in got] == [_SHARED_BODY], (
                f"a case's comments were {[b for _, b in got]!r}, expected only the shared note"
            )
            assert [i for i, _ in got] == [item_by_case[case_id]], (
                "a case's only comment is not the related item the batch reported for it"
            )
        if time.monotonic() > end:
            break
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
