"""archiving-options-naming-an-archive-in-another-region-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "archiving-options-naming-an-archive-in-another-region-rejected"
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
    """A configuration set archives only into a Mail Manager archive in its own Region: the
    live archive's ARN with another Region swapped in is refused with BadRequestException
    naming the set's Region, and the unchanged ARN is accepted.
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
        f"the new archive's id should read a-<1-64 word characters>, got {archive_id!r}"
    )
    live_arn = mm.get_archive(ArchiveId=archive_id)["ArchiveArn"]
    own_arn = (rf"arn:aws(-[a-z-]+)?:ses:{re.escape(ctx.region)}:{ctx.account}:"
               rf"mailmanager-archive/{re.escape(archive_id)}")
    assert re.fullmatch(own_arn, live_arn), (
        f"the archive's ARN should name {ctx.region!r}, this account and its id, got {live_arn!r}"
    )

    # Only the Region field of the ARN changes; the request names it and creates nothing there.
    foreign_region = "us-east-2" if ctx.region == "us-east-1" else "us-east-1"
    parts = live_arn.split(":")
    foreign_arn = ":".join(parts[:3] + [foreign_region] + parts[4:])

    config_set = ctx.unique_name("sim2real-xsvc-cs-")
    sesv2.create_configuration_set(
        ConfigurationSetName=config_set, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(
        lambda: sesv2.delete_configuration_set(ConfigurationSetName=config_set),
        "NotFoundException",
    ))

    refused = _refusal(lambda: sesv2.put_configuration_set_archiving_options(
        ConfigurationSetName=config_set, ArchiveArn=foreign_arn))
    expected = (
        "BadRequestException",
        f"Invalid Archive destination, must be in region <{ctx.region}>.",
        400,
    )
    assert refused == expected, f"expected {expected!r}, got {refused!r}"

    unchanged = sesv2.get_configuration_set(ConfigurationSetName=config_set)
    assert "ArchivingOptions" not in unchanged, (
        f"the refused ARN must not be stored; got {unchanged.get('ArchivingOptions')!r}"
    )

    sesv2.put_configuration_set_archiving_options(
        ConfigurationSetName=config_set, ArchiveArn=live_arn
    )
    accepted = sesv2.get_configuration_set(ConfigurationSetName=config_set)
    assert accepted.get("ArchivingOptions") == {"ArchiveArn": live_arn}, (
        f"expected ArchivingOptions naming the same-Region archive, "
        f"got {accepted.get('ArchivingOptions')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
