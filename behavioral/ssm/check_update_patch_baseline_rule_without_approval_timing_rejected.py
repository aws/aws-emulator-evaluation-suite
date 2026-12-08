"""update-patch-baseline-rule-without-approval-timing-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-patch-baseline-rule-without-approval-timing-rejected"
GROUP = "patch-baselines"
SERVICES = ["ssm"]

_FILTERS = {"PatchFilters": [{"Key": "CLASSIFICATION", "Values": ["Security"]}]}


def _code_and_message(call) -> tuple[str, str]:
    """The (Code, Message) pair ``call`` is refused with; returning normally fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"].get("Code", ""), exc.response["Error"].get("Message", "")
    raise AssertionError(f"the update was accepted when a refusal was expected: {answer!r}")


def _baseline_gone(ssm, baseline_id: str):
    """Delete the baseline; only a baseline already removed counts as done."""

    def undo() -> None:
        try:
            ssm.delete_patch_baseline(BaselineId=baseline_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DoesNotExistException":
                raise

    return undo


def _settles(read, want, what: str, budget_s: float = 90.0) -> None:
    """Poll ``read()`` until it equals ``want``; raise quoting the last value when time runs out."""
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: reads {got!r}, expected {want!r}")
        time.sleep(2)


def _timing(ssm, baseline_id: str) -> list[tuple]:
    """(ApproveAfterDays, ApproveUntilDate) of each stored approval rule, in order."""
    rules = ssm.get_patch_baseline(BaselineId=baseline_id)["ApprovalRules"]["PatchRules"]
    return [(r.get("ApproveAfterDays"), r.get("ApproveUntilDate")) for r in rules]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An approval rule must carry ApproveAfterDays or ApproveUntilDate: an update whose rule has
    neither is refused and leaves the stored rules as they were, while either one alone is accepted.

    Reference: https://docs.aws.amazon.com/systems-manager/latest/APIReference/API_PatchRule.html
    """
    ssm = ctx.client("ssm")
    name = ctx.unique_name("sim2real-pb-rule-")

    created = ssm.create_patch_baseline(
        Name=name,
        OperatingSystem="AMAZON_LINUX_2",
        Description="sim2real baseline whose approval rule is updated",
        ApprovalRules={"PatchRules": [{"PatchFilterGroup": _FILTERS, "ApproveAfterDays": 7}]},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    baseline_id = created["BaselineId"]
    ctx.on_cleanup(_baseline_gone(ssm, baseline_id))
    assert re.fullmatch(r"pb-[0-9a-f]{17}", baseline_id), (
        f"CreatePatchBaseline returned a BaselineId of unexpected shape (length {len(baseline_id)})"
    )
    _settles(lambda: _timing(ssm, baseline_id), [(7, None)], "the new baseline's rule timing")

    got = _code_and_message(lambda: ssm.update_patch_baseline(
        BaselineId=baseline_id,
        ApprovalRules={"PatchRules": [{"PatchFilterGroup": _FILTERS}]},
    ))
    assert got == ("ValidationException", "Approval time fields of PatchRule cannot be null"), (
        f"a rule with neither approval setting gave {got!r}"
    )
    _settles(lambda: _timing(ssm, baseline_id), [(7, None)], "after the refused update, the rule timing")

    # Each legal neighbour: the same rule with one of the two settings.
    ssm.update_patch_baseline(
        BaselineId=baseline_id,
        ApprovalRules={"PatchRules": [{"PatchFilterGroup": _FILTERS, "ApproveAfterDays": 14}]},
    )
    _settles(lambda: _timing(ssm, baseline_id), [(14, None)], "after ApproveAfterDays 14, the rule timing")
    ssm.update_patch_baseline(
        BaselineId=baseline_id,
        ApprovalRules={"PatchRules": [{"PatchFilterGroup": _FILTERS, "ApproveUntilDate": "2025-01-15"}]},
    )
    _settles(lambda: _timing(ssm, baseline_id), [(None, "2025-01-15")], "after ApproveUntilDate 2025-01-15, the rule timing")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
