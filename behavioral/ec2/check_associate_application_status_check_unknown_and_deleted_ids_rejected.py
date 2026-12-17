"""associate-application-status-check-unknown-and-deleted-ids-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "associate-application-status-check-unknown-and-deleted-ids-rejected"
GROUP = "application-status-checks"
SERVICES = ["ec2"]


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; a call that succeeds raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the association was expected to be refused, but it returned {answer!r}")


def _poll(read, settled, what: str, budget_s: float = 90.0):
    """Read until ``settled(value)``; raise naming ``what`` and the last value."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if settled(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _tag_pairs(ec2, check_id: str) -> set:
    found = ec2.describe_application_status_check_associations(ApplicationStatusCheckIds=[check_id])
    return {(a.get("Key"), a.get("Value")) for a in found["Associations"] if a.get("AssociationType") == "tag"}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """An application status check the account owns accepts a tag association; one never created
    is refused InvalidApplicationStatusCheckId.NotFound, and a deleted one is refused InvalidParameter.
    """
    ec2 = ctx.client("ec2")
    created = ec2.create_application_status_check(
        Port=80, Protocol="http", Path="/",
        TagSpecifications=[{"ResourceType": "application-status-check",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["ApplicationStatusCheck"]
    check_id = created["ApplicationStatusCheckId"]
    ctx.on_cleanup(_teardown(lambda c=check_id: ec2.delete_application_status_check(ApplicationStatusCheckId=c),
                             "InvalidApplicationStatusCheckId.NotFound"))
    assert re.fullmatch(r"asc-[0-9a-f]{8,17}", check_id), f"CreateApplicationStatusCheck returned id {check_id!r}"

    key = "sim2real-health-group"
    value = ctx.unique_name("grp-")
    target = [{"Key": key, "Value": value}]

    # Positive control: the owned check takes the tag association and gives it up on disassociate.
    added = ec2.associate_application_status_check(ApplicationStatusCheckId=check_id,
                                                   TargetTagAssociations=target)
    ok = [(r["ApplicationStatusCheckId"], r["AssociationValue"]) for r in added["SuccessfulResults"]]
    assert ok == [(check_id, f"{key}={value}")], f"successful results were {added['SuccessfulResults']!r}"
    assert added["UnsuccessfulResults"] == [], f"unsuccessful results were {added['UnsuccessfulResults']!r}"
    _poll(lambda: _tag_pairs(ec2, check_id), lambda pairs: (key, value) in pairs, "the tag association listed")

    # A well-formed id of the same shape that this account never created.
    tail = check_id[4:]
    unknown = "asc-" + "".join("1" if ch == "0" else "0" for ch in tail)
    code, message = _refusal(lambda: ec2.associate_application_status_check(
        ApplicationStatusCheckId=unknown, TargetTagAssociations=target))
    assert (code, message) == (
        "InvalidApplicationStatusCheckId.NotFound",
        f"The application-status-check ID '{unknown}' does not exist",
    ), f"associating a never-created check answered {(code, message)!r}"
    unseen = ec2.describe_application_status_checks(ApplicationStatusCheckIds=[unknown])["ApplicationStatusChecks"]
    assert unseen == [], f"the refused id is listed as a check: {unseen!r}"

    dropped = ec2.disassociate_application_status_check(ApplicationStatusCheckId=check_id,
                                                        TargetTagAssociations=target)
    undone = [(r["ApplicationStatusCheckId"], r["AssociationValue"]) for r in dropped["SuccessfulResults"]]
    assert undone == [(check_id, f"{key}={value}")], f"disassociate results were {dropped['SuccessfulResults']!r}"
    assert dropped["UnsuccessfulResults"] == [], f"disassociate unsuccessful {dropped['UnsuccessfulResults']!r}"
    _poll(lambda: _tag_pairs(ec2, check_id), lambda pairs: (key, value) not in pairs,
          "the tag association gone after the disassociate")
    gone = ec2.delete_application_status_check(ApplicationStatusCheckId=check_id)["ApplicationStatusCheck"]
    assert gone["ApplicationStatusCheckId"] == check_id, f"the delete echoed {gone['ApplicationStatusCheckId']!r}"
    _poll(lambda: ec2.describe_application_status_checks(ApplicationStatusCheckIds=[check_id])[
        "ApplicationStatusChecks"], lambda checks: checks == [], "the deleted check absent from its describe")

    code, message = _refusal(lambda: ec2.associate_application_status_check(
        ApplicationStatusCheckId=check_id, TargetTagAssociations=target))
    assert (code, message) == (
        "InvalidParameter",
        f"The ApplicationStatusCheck '{check_id}' does not exist.",
    ), f"associating the deleted check answered {(code, message)!r}"
    stale = _tag_pairs(ec2, check_id)
    assert stale == set(), f"the refused call left tag associations on the deleted id: {sorted(stale)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
