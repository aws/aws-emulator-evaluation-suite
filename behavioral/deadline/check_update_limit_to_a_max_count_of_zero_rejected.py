"""update-limit-to-a-max-count-of-zero-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-limit-to-a-max-count-of-zero-rejected"
GROUP = "limits"
SERVICES = ["deadline"]

_MAX_COUNT = 2**31 - 1  # the modeled upper bound of maxCount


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
    """The (code, message) ``fn`` raises; an unexpected success raises with what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the update to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateLimit refuses a maxCount of 0 and leaves the limit's members as they were, while the
    neighbouring maxCount of 1 in the identical request is accepted and read back.
    """
    dl = ctx.client("deadline")
    farm_id = dl.create_farm(
        displayName=ctx.unique_name("sim2real-behav-farm-"), tags={"sim2real": CHECK}
    )["farmId"]
    ctx.on_cleanup(_teardown(lambda: dl.delete_farm(farmId=farm_id), "ResourceNotFoundException"))
    label = ctx.unique_name("sim2real-behav-limit-")
    limit_id = dl.create_limit(
        farmId=farm_id, displayName=label, amountRequirementName="amount.gpuSeat", maxCount=4
    )["limitId"]
    ctx.on_cleanup(
        _teardown(
            lambda: dl.delete_limit(farmId=farm_id, limitId=limit_id), "ResourceNotFoundException"
        )
    )

    renamed = ctx.unique_name("sim2real-behav-limit-")
    sent = 0
    got = _refusal(
        lambda: dl.update_limit(
            farmId=farm_id, limitId=limit_id, displayName=renamed, maxCount=sent
        )
    )
    want = (
        "ValidationException",
        f"The maxCount {sent} is not -1 or an integer between 1 and {_MAX_COUNT}",
    )
    assert got == want, f"maxCount {sent} was refused with {got!r}, expected {want!r}"

    held = dl.get_limit(farmId=farm_id, limitId=limit_id)
    assert (held["maxCount"], held["displayName"]) == (4, label), (
        f"the refused update changed the limit to maxCount={held['maxCount']!r} "
        f"displayName={held['displayName']!r}"
    )
    assert held.get("updatedAt") is None, f"a refused update set updatedAt {held['updatedAt']!r}"

    dl.update_limit(farmId=farm_id, limitId=limit_id, displayName=renamed, maxCount=1)
    moved = dl.get_limit(farmId=farm_id, limitId=limit_id)
    assert (moved["maxCount"], moved["displayName"]) == (1, renamed), (
        f"the accepted update reads maxCount={moved['maxCount']!r} "
        f"displayName={moved['displayName']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
