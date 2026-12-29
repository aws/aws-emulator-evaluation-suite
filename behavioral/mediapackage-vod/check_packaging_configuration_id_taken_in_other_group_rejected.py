"""packaging-configuration-id-taken-in-other-group-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "packaging-configuration-id-taken-in-other-group-rejected"
GROUP = "uniqueness"
SERVICES = ["mediapackage-vod"]

_HLS = {"HlsManifests": [{"ManifestName": "index"}]}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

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
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _listed_ids(mpv, group_id: str) -> set:
    pages = mpv.get_paginator("list_packaging_configurations").paginate(PackagingGroupId=group_id)
    return {c["Id"] for page in pages for c in page["PackagingConfigurations"]}


def _gone(mpv, config_id: str) -> bool:
    try:
        mpv.describe_packaging_configuration(Id=config_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return True
        raise
    return False


def _until(predicate, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = predicate()
        if value:
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"timed out after {budget_s:.0f}s waiting for {what}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A packaging configuration id is unique across packaging groups: reusing it in a second group
    is refused with UnprocessableEntityException, and the id becomes usable there once deleted.
    """
    mpv = ctx.client("mediapackage-vod")
    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, (left - 60.0) / 3))
    first_group = ctx.unique_name("sim2real-behav-mpvuniq-a-")
    second_group = ctx.unique_name("sim2real-behav-mpvuniq-b-")
    shared_id = ctx.unique_name("sim2real-behav-mpvuniq-cfg-")
    control_id = ctx.unique_name("sim2real-behav-mpvuniq-ctl-")

    for group_id in (first_group, second_group):
        mpv.create_packaging_group(Id=group_id, Tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(lambda g=group_id: mpv.delete_packaging_group(Id=g), "NotFoundException"))

    mpv.create_packaging_configuration(
        Id=shared_id, PackagingGroupId=first_group, HlsPackage=_HLS, Tags={"sim2real": CHECK}
    )
    ctx.on_cleanup(_teardown(lambda: mpv.delete_packaging_configuration(Id=shared_id), "NotFoundException"))

    # Positive control: a fresh id in the second group is accepted.
    mpv.create_packaging_configuration(
        Id=control_id, PackagingGroupId=second_group, HlsPackage=_HLS, Tags={"sim2real": CHECK}
    )
    ctx.on_cleanup(_teardown(lambda: mpv.delete_packaging_configuration(Id=control_id), "NotFoundException"))

    got = _refusal(lambda: mpv.create_packaging_configuration(
        Id=shared_id, PackagingGroupId=second_group, HlsPackage=_HLS, Tags={"sim2real": CHECK}
    ))
    assert got == ("UnprocessableEntityException", f"PackagingConfig with id={shared_id} already exists"), (
        f"reusing the id in another group answered {got!r}"
    )

    owner = mpv.describe_packaging_configuration(Id=shared_id)["PackagingGroupId"]
    assert owner == first_group, f"after the refusal the id belongs to group {owner!r}, not the first group"
    second_listed = _until(
        lambda: {control_id} <= (ids := _listed_ids(mpv, second_group)) and ids,
        budget, "the control configuration to list under the second group",
    )
    assert second_listed == {control_id}, (
        f"the second group lists {sorted(second_listed)!r}; expected only the control configuration"
    )

    # Restore: free the id, then the identical call succeeds.
    mpv.delete_packaging_configuration(Id=shared_id)
    _until(
        lambda: _gone(mpv, shared_id),
        budget, "the deleted configuration to read as not found",
    )
    created = mpv.create_packaging_configuration(
        Id=shared_id, PackagingGroupId=second_group, HlsPackage=_HLS, Tags={"sim2real": CHECK}
    )
    assert created["PackagingGroupId"] == second_group, (
        f"the re-created configuration reports group {created['PackagingGroupId']!r}"
    )
    moved = mpv.describe_packaging_configuration(Id=shared_id)["PackagingGroupId"]
    assert moved == second_group, f"the re-created configuration reads back in group {moved!r}"
    _until(
        lambda: _listed_ids(mpv, second_group) == {control_id, shared_id},
        budget, "both configurations to list under the second group",
    )
    _until(
        lambda: shared_id not in _listed_ids(mpv, first_group),
        budget, "the first group to stop listing the moved id",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
