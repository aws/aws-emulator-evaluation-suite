"""update-patch-baseline-approve-after-days-above-360-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-patch-baseline-approve-after-days-above-360-rejected"
GROUP = "validation"
SERVICES = ["ssm"]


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


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _rules(days: int) -> dict:
    return {
        "PatchRules": [
            {
                "PatchFilterGroup": {
                    "PatchFilters": [{"Key": "CLASSIFICATION", "Values": ["Security"]}]
                },
                "ApproveAfterDays": days,
            }
        ]
    }


def _approve_days(ssm, baseline_id: str) -> list:
    rules = ssm.get_patch_baseline(BaselineId=baseline_id)["ApprovalRules"]["PatchRules"]
    return [r.get("ApproveAfterDays") for r in rules]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdatePatchBaseline refuses an approval rule with ApproveAfterDays 361 and keeps the stored
    rule, while 360, the documented maximum, is accepted and read back.
    """
    ssm = ctx.client("ssm")
    baseline_id = ssm.create_patch_baseline(
        Name=ctx.unique_name("sim2real-pbdays-"),
        OperatingSystem="AMAZON_LINUX_2023",
        ApprovalRules=_rules(7),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["BaselineId"]
    ctx.on_cleanup(
        _teardown(lambda: ssm.delete_patch_baseline(BaselineId=baseline_id), "DoesNotExistException")
    )
    assert baseline_id.startswith("pb-") and len(baseline_id) == 20, (
        f"CreatePatchBaseline returned an id of unexpected shape (length {len(baseline_id)})"
    )
    assert _approve_days(ssm, baseline_id) == [7], "the created rule did not read back 7 days"

    got = _refusal(lambda: ssm.update_patch_baseline(BaselineId=baseline_id, ApprovalRules=_rules(361)))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value '361' at "
        "'approvalRules.patchRules.1.member.approveAfterDays' failed to satisfy constraint: "
        "Member must have value less than or equal to 360",
    ), (
        f"ApproveAfterDays 361 gave {got!r}"
    )
    assert _approve_days(ssm, baseline_id) == [7], (
        f"a refused update changed the stored rule to {_approve_days(ssm, baseline_id)!r}"
    )

    updated = ssm.update_patch_baseline(BaselineId=baseline_id, ApprovalRules=_rules(360))
    echoed = [r["ApproveAfterDays"] for r in updated["ApprovalRules"]["PatchRules"]]
    assert echoed == [360], f"UpdatePatchBaseline echoed {echoed!r} for 360 days"
    assert _approve_days(ssm, baseline_id) == [360], (
        f"GetPatchBaseline reads {_approve_days(ssm, baseline_id)!r} after the accepted update"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
