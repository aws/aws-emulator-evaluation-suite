"""patch-group-registration-reads-back-per-operating-system."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "patch-group-registration-reads-back-per-operating-system"
GROUP = "representation"
SERVICES = ["ssm"]

_ID_SHAPE = re.compile(r"pb-[0-9a-f]{17}")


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


def _baseline(ctx, ssm, operating_system: str) -> str:
    baseline_id = ssm.create_patch_baseline(
        Name=ctx.unique_name("sim2real-pgos-"),
        OperatingSystem=operating_system,
        ApprovedPatches=["zlib"] if operating_system == "DEBIAN" else ["KB5005573"],
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["BaselineId"]
    ctx.on_cleanup(
        _teardown(lambda: ssm.delete_patch_baseline(BaselineId=baseline_id), "DoesNotExistException")
    )
    assert _ID_SHAPE.fullmatch(baseline_id), f"CreatePatchBaseline returned BaselineId {baseline_id!r}"
    return baseline_id


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A patch group holding letters, spaces, digits and every allowed symbol registers to one
    baseline per operating system, and GetPatchBaselineForPatchGroup returns, per operating system,
    the registered BaselineId, the PatchGroup byte for byte and that OperatingSystem."""
    ssm = ctx.client("ssm")
    group = ctx.unique_name("sim2real-pg-") + " Équipe web 2 _.:/=+@"

    registered = {}
    for operating_system in ("DEBIAN", "WINDOWS"):
        baseline_id = _baseline(ctx, ssm, operating_system)
        reply = ssm.register_patch_baseline_for_patch_group(BaselineId=baseline_id, PatchGroup=group)
        ctx.on_cleanup(
            _teardown(
                lambda b=baseline_id: ssm.deregister_patch_baseline_for_patch_group(
                    BaselineId=b, PatchGroup=group
                ),
                "DoesNotExistException",
            )
        )
        reply.pop("ResponseMetadata")
        assert reply == {"BaselineId": baseline_id, "PatchGroup": group}, (
            f"RegisterPatchBaselineForPatchGroup for {operating_system} answered {reply!r}"
        )
        registered[operating_system] = baseline_id

    for operating_system, baseline_id in registered.items():
        got = ssm.get_patch_baseline_for_patch_group(
            PatchGroup=group, OperatingSystem=operating_system
        )
        got.pop("ResponseMetadata")
        expected = {
            "BaselineId": baseline_id,
            "PatchGroup": group,
            "OperatingSystem": operating_system,
        }
        assert got == expected, (
            f"GetPatchBaselineForPatchGroup for {operating_system} returned {got!r}, "
            f"expected {expected!r}"
        )
        groups = ssm.get_patch_baseline(BaselineId=baseline_id)["PatchGroups"]
        assert groups == [group], (
            f"the {operating_system} baseline lists patch groups {groups!r}, expected only {group!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
