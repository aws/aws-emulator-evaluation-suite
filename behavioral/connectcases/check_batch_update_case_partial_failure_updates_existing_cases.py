"""batch-update-case-partial-failure-updates-existing-cases."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'batch-update-case-partial-failure-updates-existing-cases'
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


def _wait_active(cc, domain_id: str, ctx) -> None:
    left = ctx.time_left()
    deadline = time.monotonic() + (120.0 if left is None else max(5.0, min(120.0, left - 60)))
    while True:
        status = cc.get_domain(domainId=domain_id)["domainStatus"]
        if status == "Active":
            return
        assert status == "CreationInProgress", f"domain reached {status!r} instead of Active"
        assert time.monotonic() < deadline, f"domain still {status!r} at the deadline"
        time.sleep(2)


def _title(cc, domain_id: str, case_id: str) -> str:
    fields = cc.get_case(domainId=domain_id, caseId=case_id, fields=[{"id": "title"}])["fields"]
    values = [f["value"]["stringValue"] for f in fields if f["id"] == "title"]
    assert len(values) == 1, f"GetCase returned title entries {values!r}"
    return values[0]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "concern:negative-classes",
      "concern:representation", "dp:api", "plane:data")
def run(ctx) -> None:
    """BatchUpdateCase updates every existing case it names and reports a missing case id in
    failedCases with CASE_NOT_FOUND, without failing the request or the other cases.
    """
    cc = ctx.client("connectcases")
    domain_id = cc.create_domain(name=ctx.unique_name("sim2real-behav-bucp-"))["domainId"]
    ctx.on_cleanup(_teardown(lambda d=domain_id: cc.delete_domain(domainId=d),
                             "ResourceNotFoundException"))
    assert re.fullmatch(_UUID, domain_id), (
        f"CreateDomain returned a domain id of {len(domain_id)} characters"
    )
    _wait_active(cc, domain_id, ctx)

    template_id = cc.create_template(
        domainId=domain_id, name=ctx.unique_name("sim2real-behav-bucp-tpl-"), status="Active"
    )["templateId"]
    ctx.on_cleanup(_teardown(lambda t=template_id: cc.delete_template(domainId=domain_id, templateId=t),
                             "ResourceNotFoundException"))
    assert re.fullmatch(_UUID, template_id), (
        f"CreateTemplate returned a template id of {len(template_id)} characters"
    )

    case_ids = []
    for label in ("first", "second"):
        cid = cc.create_case(
            domainId=domain_id, templateId=template_id,
            fields=[{"id": "title", "value": {"stringValue": f"original {label} title"}}],
        )["caseId"]
        ctx.on_cleanup(_teardown(lambda c=cid: cc.delete_case(domainId=domain_id, caseId=c),
                                 "ResourceNotFoundException"))
        assert re.fullmatch(_UUID, cid), f"CreateCase returned case id {cid!r}"
        case_ids.append(cid)

    missing_id = str(uuid.uuid4())
    new_title = "batch revised title"
    resp = cc.batch_update_case(
        domainId=domain_id,
        cases=[{"caseIdentifier": {"caseId": c}} for c in (*case_ids, missing_id)],
        fields=[],
        title=new_title,
    )

    succeeded = sorted(e["caseIdentifier"]["caseId"] for e in resp["successfulCases"])
    assert succeeded == sorted(case_ids), (
        f"successfulCases named {succeeded!r}, expected exactly the two existing cases"
    )
    failed = resp["failedCases"]
    assert len(failed) == 1, f"failedCases held {len(failed)} entries: {failed!r}"
    entry = failed[0]
    assert entry["caseIdentifier"]["caseId"] == missing_id, (
        f"the failed entry names case {entry['caseIdentifier']!r}, not the missing id"
    )
    got = (entry["errorCode"], entry["errorMessage"])
    assert got == ("CASE_NOT_FOUND", "The case could not be found"), (
        f"the missing case failed with {got!r}"
    )

    for cid in case_ids:
        left = ctx.time_left()
        deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60)))
        title = _title(cc, domain_id, cid)
        while title != new_title and time.monotonic() < deadline:
            time.sleep(1)
            title = _title(cc, domain_id, cid)
        assert title == new_title, f"GetCase reads title {title!r} after the batch update"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
