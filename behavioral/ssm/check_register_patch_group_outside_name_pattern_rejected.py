"""register-patch-group-outside-name-pattern-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "register-patch-group-outside-name-pattern-rejected"
GROUP = "validation"
SERVICES = ["ssm"]

_ID_SHAPE = re.compile(r"pb-[0-9a-f]{17}")
_PATTERN = r"^([\p{L}\p{Z}\p{N}_.:/=+\-@]*)$"


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; a success raises, quoting the reply."""
    try:
        reply = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {reply!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """RegisterPatchBaselineForPatchGroup refuses a PatchGroup holding '#', outside the name
    pattern, and registers nothing; the same name with '@' in its place registers and reads back."""
    ssm = ctx.client("ssm")
    baseline_id = ssm.create_patch_baseline(
        Name=ctx.unique_name("sim2real-pgpattern-"),
        OperatingSystem="UBUNTU",
        ApprovedPatches=["libc6"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["BaselineId"]
    ctx.on_cleanup(
        _teardown(lambda: ssm.delete_patch_baseline(BaselineId=baseline_id), "DoesNotExistException")
    )
    assert _ID_SHAPE.fullmatch(baseline_id), f"CreatePatchBaseline returned BaselineId {baseline_id!r}"

    stem = ctx.unique_name("sim2real-pgpat-")
    refused_group = f"{stem}#ops"
    allowed_group = f"{stem}@ops"

    def register_refused():
        reply = ssm.register_patch_baseline_for_patch_group(
            BaselineId=baseline_id, PatchGroup=refused_group
        )
        ctx.on_cleanup(
            _teardown(
                lambda: ssm.deregister_patch_baseline_for_patch_group(
                    BaselineId=baseline_id, PatchGroup=refused_group
                ),
                "DoesNotExistException",
            )
        )
        return reply

    got = _refused(register_refused)
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{refused_group}' at 'patchGroup' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: {_PATTERN}",
    ), f"a PatchGroup holding '#' was answered {got!r}"

    groups = ssm.get_patch_baseline(BaselineId=baseline_id)["PatchGroups"]
    assert groups == [], f"the refused registration left the baseline with patch groups {groups!r}"

    reply = ssm.register_patch_baseline_for_patch_group(
        BaselineId=baseline_id, PatchGroup=allowed_group
    )
    ctx.on_cleanup(
        _teardown(
            lambda: ssm.deregister_patch_baseline_for_patch_group(
                BaselineId=baseline_id, PatchGroup=allowed_group
            ),
            "DoesNotExistException",
        )
    )
    assert reply["BaselineId"] == baseline_id, "the '@' neighbour registered another baseline"
    assert reply["PatchGroup"] == allowed_group, (
        f"the '@' neighbour registered as {reply['PatchGroup']!r}, expected {allowed_group!r}"
    )
    resolved = ssm.get_patch_baseline_for_patch_group(
        PatchGroup=allowed_group, OperatingSystem="UBUNTU"
    )["BaselineId"]
    assert resolved == baseline_id, "the '@' neighbour resolves to a baseline other than the created one"
    groups = ssm.get_patch_baseline(BaselineId=baseline_id)["PatchGroups"]
    assert groups == [allowed_group], (
        f"after the '@' registration the baseline lists {groups!r}, expected only {allowed_group!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
