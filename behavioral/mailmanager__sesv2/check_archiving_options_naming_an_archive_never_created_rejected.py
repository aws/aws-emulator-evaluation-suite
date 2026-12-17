"""archiving-options-naming-an-archive-never-created-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "archiving-options-naming-an-archive-never-created-rejected"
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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutConfigurationSetArchivingOptions resolves ArchiveArn against Mail Manager: a well-formed
    ARN of an archive never created is refused with BadRequestException and leaves the set
    unarchived, while the ARN of a live archive in the same account is accepted.
    """
    sesv2 = ctx.client("sesv2")
    mm = ctx.client("mailmanager")

    archive_id = mm.create_archive(
        ArchiveName=ctx.unique_name("sim2real-xsvc-arc-"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ArchiveId"]
    ctx.on_cleanup(_teardown(lambda: mm.delete_archive(ArchiveId=archive_id),
                             "ResourceNotFoundException"))
    assert re.fullmatch(r"a-\w{1,64}", archive_id), (
        f"expected an ArchiveId of the form a-<1-64 word characters>, got {archive_id!r}"
    )
    live_arn = mm.get_archive(ArchiveId=archive_id)["ArchiveArn"]
    arn_form = (rf"arn:aws(-[a-z-]+)?:ses:{re.escape(ctx.region)}:{ctx.account}:"
                rf"mailmanager-archive/{re.escape(archive_id)}")
    assert re.fullmatch(arn_form, live_arn), (
        f"expected the archive ARN in this Region and account ending in its ArchiveId, got {live_arn!r}"
    )
    # Same account, Region and id shape as the live archive, but an id nothing ever minted.
    ghost_arn = live_arn.rsplit("/", 1)[0] + "/a-" + "0" * 30
    assert ghost_arn != live_arn, f"the unminted ARN collided with the live one: {live_arn!r}"

    config_set = ctx.unique_name("sim2real-xsvc-cs-")
    sesv2.create_configuration_set(
        ConfigurationSetName=config_set, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(
        lambda: sesv2.delete_configuration_set(ConfigurationSetName=config_set),
        "NotFoundException",
    ))

    refused = _refusal(lambda: sesv2.put_configuration_set_archiving_options(
        ConfigurationSetName=config_set, ArchiveArn=ghost_arn))
    expected = ("BadRequestException", f"Archive <{ghost_arn}> does not exists", 400)
    assert refused == expected, f"expected {expected!r}, got {refused!r}"

    after_refusal = sesv2.get_configuration_set(ConfigurationSetName=config_set)
    assert "ArchivingOptions" not in after_refusal, (
        f"the refused ARN must not be stored; got {after_refusal.get('ArchivingOptions')!r}"
    )

    sesv2.put_configuration_set_archiving_options(
        ConfigurationSetName=config_set, ArchiveArn=live_arn
    )
    accepted = sesv2.get_configuration_set(ConfigurationSetName=config_set)
    assert accepted.get("ArchivingOptions") == {"ArchiveArn": live_arn}, (
        f"expected ArchivingOptions naming the live archive, got {accepted.get('ArchivingOptions')!r}"
    )

    # A second refusal leaves the accepted association in place.
    again = _refusal(lambda: sesv2.put_configuration_set_archiving_options(
        ConfigurationSetName=config_set, ArchiveArn=ghost_arn))
    assert again == expected, f"expected {expected!r}, got {again!r}"
    kept = sesv2.get_configuration_set(ConfigurationSetName=config_set)
    assert kept.get("ArchivingOptions") == {"ArchiveArn": live_arn}, (
        f"a refused update must keep the live archive, got {kept.get('ArchivingOptions')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
