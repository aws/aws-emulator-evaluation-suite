"""archiving-options-naming-an-archive-pending-deletion-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "archiving-options-naming-an-archive-pending-deletion-rejected"
GROUP = "archiving"
SERVICES = ["mailmanager", "sesv2"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str, int]:
    """``(code, message, HTTP status)`` of the refused call; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", ""), exc.response["ResponseMetadata"]["HTTPStatusCode"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _new_archive(ctx, mm) -> tuple[str, str]:
    archive_id = mm.create_archive(
        ArchiveName=ctx.unique_name("sim2real-xsvc-arc-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ArchiveId"]
    ctx.on_cleanup(_teardown(lambda: mm.delete_archive(ArchiveId=archive_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"a-\w{1,64}", archive_id), (
        f"CreateArchive answered an id outside the form a-<1-64 word characters>: {archive_id!r}"
    )
    arn = mm.get_archive(ArchiveId=archive_id)["ArchiveArn"]
    assert re.fullmatch(
        rf"arn:aws(-[a-z-]+)?:ses:{re.escape(ctx.region)}:{ctx.account}:"
        rf"mailmanager-archive/{re.escape(archive_id)}",
        arn,
    ), f"GetArchive answered an ARN outside this Region, account and archive id: {arn!r}"
    return archive_id, arn


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Once DeleteArchive moves a Mail Manager archive to PENDING_DELETION, SES refuses to
    associate a configuration set with it (BadRequestException naming the state), while an
    ACTIVE archive is accepted for the same set.
    """
    sesv2 = ctx.client("sesv2")
    mm = ctx.client("mailmanager")

    doomed_id, doomed_arn = _new_archive(ctx, mm)
    active_id, active_arn = _new_archive(ctx, mm)
    assert doomed_arn != active_arn, f"two archives answered the same ARN: {active_arn!r}"

    config_set = ctx.unique_name("sim2real-xsvc-cs-")
    sesv2.create_configuration_set(
        ConfigurationSetName=config_set, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(
        lambda: sesv2.delete_configuration_set(ConfigurationSetName=config_set),
        "NotFoundException",
    ))

    mm.delete_archive(ArchiveId=doomed_id)
    state = mm.get_archive(ArchiveId=doomed_id)["ArchiveState"]
    assert state == "PENDING_DELETION", f"expected PENDING_DELETION after delete, got {state!r}"

    refused = _refusal(lambda: sesv2.put_configuration_set_archiving_options(
        ConfigurationSetName=config_set, ArchiveArn=doomed_arn))
    expected = ("BadRequestException", f"Archive <{doomed_arn}> is in state <PENDING_DELETION>.", 400)
    assert refused == expected, f"expected {expected!r}, got {refused!r}"

    unchanged = sesv2.get_configuration_set(ConfigurationSetName=config_set)
    assert "ArchivingOptions" not in unchanged, (
        f"the refused archive must not be stored; got {unchanged.get('ArchivingOptions')!r}"
    )

    active_state = mm.get_archive(ArchiveId=active_id)["ArchiveState"]
    assert active_state == "ACTIVE", f"expected the control archive ACTIVE, got {active_state!r}"
    sesv2.put_configuration_set_archiving_options(
        ConfigurationSetName=config_set, ArchiveArn=active_arn
    )
    accepted = sesv2.get_configuration_set(ConfigurationSetName=config_set)
    assert accepted.get("ArchivingOptions") == {"ArchiveArn": active_arn}, (
        f"expected ArchivingOptions naming the ACTIVE archive, got {accepted.get('ArchivingOptions')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
