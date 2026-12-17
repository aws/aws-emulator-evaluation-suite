"""create-configuration-set-with-an-archive-never-created-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-configuration-set-with-an-archive-never-created-rejected"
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
    """CreateConfigurationSet checks ArchivingOptions before it creates anything: an ARN of an
    archive never created is refused with BadRequestException and no set of that name exists,
    and the same name with a live archive's ARN then creates the set.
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
        f"CreateArchive returned an ArchiveId not of the form a-<1-64 word characters>: {archive_id!r}"
    )
    live_arn = mm.get_archive(ArchiveId=archive_id)["ArchiveArn"]
    assert re.fullmatch(
        rf"arn:aws(-[a-z-]+)?:ses:{re.escape(ctx.region)}:{ctx.account}:"
        rf"mailmanager-archive/{re.escape(archive_id)}",
        live_arn,
    ), f"GetArchive returned an ArchiveArn not naming this Region, account and archive: {live_arn!r}"
    ghost_arn = live_arn.rsplit("/", 1)[0] + "/a-" + "1" * 28
    assert ghost_arn != live_arn, f"the unminted ARN collided with the live one: {live_arn!r}"

    name = ctx.unique_name("sim2real-xsvc-cs-")
    # Registered before the create so a wrongly accepted request is still cleaned up.
    ctx.on_cleanup(_teardown(
        lambda: sesv2.delete_configuration_set(ConfigurationSetName=name),
        "NotFoundException",
    ))

    refused = _refusal(lambda: sesv2.create_configuration_set(
        ConfigurationSetName=name,
        ArchivingOptions={"ArchiveArn": ghost_arn},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    ))
    expected = ("BadRequestException", f"Archive <{ghost_arn}> does not exists", 400)
    assert refused == expected, f"expected {expected!r}, got {refused!r}"

    missing = _refusal(lambda: sesv2.get_configuration_set(ConfigurationSetName=name))
    expected_missing = ("NotFoundException", f"Configuration set <{name}> does not exist.", 404)
    assert missing == expected_missing, (
        f"expected no configuration set after the refused create: {expected_missing!r}, "
        f"got {missing!r}"
    )

    sesv2.create_configuration_set(
        ConfigurationSetName=name,
        ArchivingOptions={"ArchiveArn": live_arn},
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    created = sesv2.get_configuration_set(ConfigurationSetName=name)
    assert created.get("ArchivingOptions") == {"ArchiveArn": live_arn}, (
        f"expected the set to archive into the live archive, got {created.get('ArchivingOptions')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
