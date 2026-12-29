"""batch-update-case-duplicate-case-ids-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'batch-update-case-duplicate-case-ids-rejected'
GROUP = 'batch-update'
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


def _title(cc, domain_id: str, case_id: str) -> str:
    fields = cc.get_case(domainId=domain_id, caseId=case_id, fields=[{"id": "title"}])["fields"]
    values = [f["value"]["stringValue"] for f in fields if f["id"] == "title"]
    assert len(values) == 1, f"GetCase returned title entries {values!r}"
    return values[0]


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A BatchUpdateCase naming one case twice is refused as a whole and leaves that case
    untouched, while the same update naming two other cases once each is applied.
    """
    cc = ctx.client("connectcases")
    domain_id = cc.create_domain(name=ctx.unique_name("sim2real-behav-bucd-"))["domainId"]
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
        domainId=domain_id, name=ctx.unique_name("sim2real-behav-bucd-tpl-"), status="Active"
    )["templateId"]
    ctx.on_cleanup(_teardown(lambda t=template_id: cc.delete_template(domainId=domain_id, templateId=t),
                             "ResourceNotFoundException"))
    assert re.fullmatch(_UUID, template_id), (
        f"CreateTemplate returned a template id of {len(template_id)} characters"
    )

    original = "duplicate target original"
    case_ids = []
    for _ in range(3):
        cid = cc.create_case(domainId=domain_id, templateId=template_id,
                             fields=[{"id": "title", "value": {"stringValue": original}}])["caseId"]
        ctx.on_cleanup(_teardown(lambda c=cid: cc.delete_case(domainId=domain_id, caseId=c),
                                 "ResourceNotFoundException"))
        assert re.fullmatch(_UUID, cid), f"CreateCase returned a case id of {len(cid)} characters"
        case_ids.append(cid)
    refused, case_b, case_c = case_ids

    refused_title = "refused duplicate update"
    got = _refusal(lambda: cc.batch_update_case(
        domainId=domain_id,
        cases=[{"caseIdentifier": {"caseId": refused}}, {"caseIdentifier": {"caseId": refused}}],
        fields=[], title=refused_title,
    ))
    assert got == ("ValidationException", f"Request can not contain duplicate case IDs. Duplicate: {refused}"), (
        f"a batch naming one case twice was refused with {got!r}"
    )

    applied_title = "accepted distinct update"
    resp = cc.batch_update_case(
        domainId=domain_id,
        cases=[{"caseIdentifier": {"caseId": case_b}}, {"caseIdentifier": {"caseId": case_c}}],
        fields=[], title=applied_title,
    )
    assert resp["failedCases"] == [], f"the distinct-id batch reported failures {resp['failedCases']!r}"
    succeeded = sorted(e["caseIdentifier"]["caseId"] for e in resp["successfulCases"])
    assert succeeded == sorted([case_b, case_c]), (
        f"successfulCases named {len(succeeded)} case(s), expected both cases"
    )
    for cid in (case_b, case_c):
        deadline = _deadline(ctx, 60.0)
        title = _title(cc, domain_id, cid)
        while title != applied_title and time.monotonic() < deadline:
            time.sleep(1)
            title = _title(cc, domain_id, cid)
        assert title == applied_title, f"GetCase reads title {title!r} after the distinct-id batch"

    assert _title(cc, domain_id, refused) == original, (
        "the case named twice in the refused batch no longer holds its original title"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
