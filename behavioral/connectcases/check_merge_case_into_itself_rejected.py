"""merge-case-into-itself-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "merge-case-into-itself-rejected"
GROUP = "validation"
SERVICES = ["connectcases"]

# Domain, template, field, case and related item ids all come back as lowercase UUIDs.
_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _uuid(value, what):
    """Return ``value`` after asserting it has the UUID form of a Cases id."""
    assert isinstance(value, str) and _UUID.fullmatch(value), (
        f"{what} is not a UUID: {type(value).__name__} of length {len(value) if isinstance(value, str) else 0}"
    )
    return value


def _teardown(undo, *not_found):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _settle(read, ok, what, budget_s=120.0):
    """Re-read until ``ok`` holds; on timeout raise with the last value read."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s}s; last value {value!r}")
        time.sleep(2.0)


def _error_of(call):
    """``(code, message)`` of the ClientError ``call`` raises; a success fails the check."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but answered {result!r}")


def _close_domain(cc, domain_id):
    cc.delete_domain(domainId=domain_id)

    def none_left():
        try:
            cc.get_domain(domainId=domain_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _settle(none_left, bool, "domain deletion")


def _status_field(cc, domain_id, case_id):
    fields = cc.get_case(domainId=domain_id, caseId=case_id, fields=[{"id": "status"}])["fields"]
    found = [f["value"].get("stringValue") for f in fields if f["id"] == "status"]
    return found[0] if found else None


def _completed_merge(cc, domain_id, case_id):
    """The case's merge status once it reads COMPLETED, else None (absent or still running)."""
    try:
        resp = cc.get_merge_cases_status(domainId=domain_id, caseId=case_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise
    return resp if resp["status"] == "COMPLETED" else None


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """StartMergeCases naming a case as its own secondary is refused with ValidationException,
    starts no merge and leaves the case open; merging a different case into it is accepted.

    Reference: https://docs.aws.amazon.com/connect/latest/APIReference/API_connect-cases_StartMergeCases.html
    """
    cc = ctx.client("connectcases")
    domain_id = cc.create_domain(name=ctx.unique_name("sim2real-behav-ccself-"))["domainId"]
    ctx.on_cleanup(_teardown(lambda d=domain_id: _close_domain(cc, d), "ResourceNotFoundException"))
    _uuid(domain_id, "CreateDomain domainId")
    status = _settle(
        lambda: cc.get_domain(domainId=domain_id)["domainStatus"],
        lambda s: s != "CreationInProgress",
        "domain activation",
    )
    assert status == "Active", f"domain settled at {status!r}, expected 'Active'"

    template_id = cc.create_template(
        domainId=domain_id, name=ctx.unique_name("sim2real-behav-ccself-tpl-"), status="Active"
    )["templateId"]
    ctx.on_cleanup(_teardown(
        lambda t=template_id: cc.delete_template(domainId=domain_id, templateId=t),
        "ResourceNotFoundException",
    ))
    _uuid(template_id, "CreateTemplate templateId")
    pair = []
    for _ in range(2):
        case_id = cc.create_case(
            domainId=domain_id,
            templateId=template_id,
            fields=[{"id": "title", "value": {"stringValue": ctx.unique_name("sim2real-behav-ccself-")}}],
        )["caseId"]
        ctx.on_cleanup(_teardown(
            lambda c=case_id: cc.delete_case(domainId=domain_id, caseId=c), "ResourceNotFoundException"
        ))
        _uuid(case_id, "CreateCase caseId")
        pair.append(case_id)
    target, other = pair
    assert target != other, "the two CreateCase calls returned the same case id"

    got = _error_of(lambda: cc.start_merge_cases(
        domainId=domain_id, caseId=target, secondaryCaseIds=[target]
    ))
    assert got == (
        "ValidationException", "Primary case ID and secondary case ID must be different."
    ), f"merging a case into itself answered {got!r}"

    none = _error_of(lambda: cc.get_merge_cases_status(domainId=domain_id, caseId=target))
    assert none == ("ResourceNotFoundException", f"No ongoing merge exists for case {target}"), (
        f"merge status after the refused merge answered {none!r}"
    )
    still = _status_field(cc, domain_id, target)
    assert still == "open", f"the refused merge left the case with status {still!r}, expected 'open'"

    cc.start_merge_cases(domainId=domain_id, caseId=target, secondaryCaseIds=[other])
    done = _settle(
        lambda: _completed_merge(cc, domain_id, other), lambda r: r is not None, "merge of the other case"
    )
    assert done.get("primaryCaseId") == target, "the accepted merge names a different primary case"
    after = _status_field(cc, domain_id, target)
    assert after == "open", f"the primary of the accepted merge reads {after!r}, expected 'open'"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
