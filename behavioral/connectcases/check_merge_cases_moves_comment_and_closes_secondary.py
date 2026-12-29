"""merge-cases-moves-comment-and-closes-secondary."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'merge-cases-moves-comment-and-closes-secondary'
GROUP = 'case-merge'
SERVICES = ['connectcases']

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises on anything but the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _deadline(ctx, cap: float) -> float:
    left = ctx.time_left()
    return time.monotonic() + (cap if left is None else max(5.0, min(cap, left - 60)))


def _related(cc, domain_id: str, case_id: str) -> list:
    items, token = [], None
    while True:
        page = cc.search_related_items(domainId=domain_id, caseId=case_id,
                                       **({"nextToken": token} if token else {}))
        items.extend(page["relatedItems"])
        token = page.get("nextToken")
        if not token:
            break
    return items


def _status(cc, domain_id: str, case_id: str) -> str:
    fields = cc.get_case(domainId=domain_id, caseId=case_id, fields=[{"id": "status"}])["fields"]
    values = [f["value"]["stringValue"] for f in fields if f["id"] == "status"]
    assert len(values) == 1, f"GetCase returned status entries {values!r}"
    return values[0]


@tags("axis:happy-path", "cap:c2", "cap:c4", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """Merging a secondary case into a primary moves its comment, under its own id, to the
    primary, links the primary to it and closes it, which a second merge refuses.
    """
    cc = ctx.client("connectcases")
    domain_id = cc.create_domain(name=ctx.unique_name("sim2real-behav-merge-"))["domainId"]
    ctx.on_cleanup(_teardown(lambda d=domain_id: cc.delete_domain(domainId=d),
                             "ResourceNotFoundException"))
    assert re.fullmatch(_UUID, domain_id), (
        f"CreateDomain returned a domain id of {len(domain_id)} characters"
    )
    deadline = _deadline(ctx, 120.0)
    status = cc.get_domain(domainId=domain_id)["domainStatus"]
    while status == "CreationInProgress" and time.monotonic() < deadline:
        time.sleep(2)
        status = cc.get_domain(domainId=domain_id)["domainStatus"]
    assert status == "Active", f"domain ended in {status!r}, expected Active"

    template_id = cc.create_template(
        domainId=domain_id, name=ctx.unique_name("sim2real-behav-merge-tpl-"), status="Active"
    )["templateId"]
    ctx.on_cleanup(_teardown(lambda t=template_id: cc.delete_template(domainId=domain_id, templateId=t),
                             "ResourceNotFoundException"))
    assert re.fullmatch(_UUID, template_id), (
        f"CreateTemplate returned a template id of {len(template_id)} characters"
    )

    primary = cc.create_case(domainId=domain_id, templateId=template_id,
                             fields=[{"id": "title", "value": {"stringValue": "kept case"}}])["caseId"]
    ctx.on_cleanup(_teardown(lambda c=primary: cc.delete_case(domainId=domain_id, caseId=c),
                             "ResourceNotFoundException"))
    secondary = cc.create_case(domainId=domain_id, templateId=template_id,
                               fields=[{"id": "title", "value": {"stringValue": "folded case"}}])["caseId"]
    ctx.on_cleanup(_teardown(lambda c=secondary: cc.delete_case(domainId=domain_id, caseId=c),
                             "ResourceNotFoundException"))
    assert re.fullmatch(_UUID, primary) and re.fullmatch(_UUID, secondary), (
        "CreateCase returned a case id that is not a UUID"
    )

    body = "customer called back about the same order"
    comment_id = cc.create_related_item(
        domainId=domain_id, caseId=secondary, type="Comment",
        content={"comment": {"body": body, "contentType": "Text/Plain"}})["relatedItemId"]
    assert re.fullmatch(_UUID, comment_id), (
        f"CreateRelatedItem returned a related item id of {len(comment_id)} characters"
    )
    deadline = _deadline(ctx, 90.0)
    before = _related(cc, domain_id, secondary)
    while not before and time.monotonic() < deadline:
        time.sleep(2)
        before = _related(cc, domain_id, secondary)
    assert [i["type"] for i in before] == ["Comment"], (
        f"the secondary case lists related item types {[i['type'] for i in before]!r} before the merge"
    )

    cc.start_merge_cases(domainId=domain_id, caseId=primary, secondaryCaseIds=[secondary],
                         relatedItemsConfiguration={"comment": True})

    deadline = _deadline(ctx, 300.0)
    merge = cc.get_merge_cases_status(domainId=domain_id, caseId=secondary)
    while merge["status"] == "IN_PROGRESS" and time.monotonic() < deadline:
        time.sleep(2)
        merge = cc.get_merge_cases_status(domainId=domain_id, caseId=secondary)
    assert merge["status"] == "COMPLETED", f"the merge ended in {merge['status']!r}"
    assert merge.get("primaryCaseId") == primary, "the merge status names another primary case"
    assert merge.get("secondaryCaseIds") == [secondary], (
        f"the merge status names {len(merge.get('secondaryCaseIds') or [])} secondary case(s)"
    )

    got = _refusal(lambda: cc.get_merge_cases_status(domainId=domain_id, caseId=primary))
    assert got == ("ResourceNotFoundException", f"No ongoing merge exists for case {primary}"), (
        f"the primary case's merge status after completion was {got!r}"
    )

    deadline = _deadline(ctx, 90.0)
    state = _status(cc, domain_id, secondary)
    while state != "closed" and time.monotonic() < deadline:
        time.sleep(2)
        state = _status(cc, domain_id, secondary)
    assert state == "closed", f"the secondary case's status is {state!r} after the merge"

    deadline = _deadline(ctx, 120.0)
    while True:
        items = _related(cc, domain_id, primary)
        comments = [(i["relatedItemId"], i["content"]["comment"]["body"])
                    for i in items if i["type"] == "Comment"]
        links = [i["content"]["connectCase"]["caseId"] for i in items if i["type"] == "ConnectCase"]
        if (comments and links) or time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert comments == [(comment_id, body)], (
        f"the primary case holds {len(comments)} comment(s), expected the secondary's under its own id"
    )
    assert links == [secondary], f"the primary case links {len(links)} case(s), expected the secondary"

    deadline = _deadline(ctx, 120.0)
    left = [i for i in _related(cc, domain_id, secondary) if i["type"] == "Comment"]
    while left and time.monotonic() < deadline:
        time.sleep(2)
        left = [i for i in _related(cc, domain_id, secondary) if i["type"] == "Comment"]
    assert not left, f"the secondary case still lists {len(left)} comment(s) after the merge"

    again = _refusal(lambda: cc.start_merge_cases(
        domainId=domain_id, caseId=primary, secondaryCaseIds=[secondary]))
    assert again == ("ValidationException", f"Cannot merge a closed case. Case ID: {secondary}"), f"merging the secondary again gave {again!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
