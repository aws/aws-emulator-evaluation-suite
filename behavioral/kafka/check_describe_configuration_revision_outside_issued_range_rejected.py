"""describe-configuration-revision-outside-issued-range-rejected."""
from __future__ import annotations

import re
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-configuration-revision-outside-issued-range-rejected"
GROUP = "validation"
SERVICES = ["kafka"]

_FIRST = b"log.retention.hours=72\n"
_SECOND = b"log.retention.hours=36\n"
_MISSING = (400, "BadRequestException", "Configuration ARN does not exist.")


def _release(msk, arn: str) -> None:
    try:
        msk.delete_configuration(Arn=arn)
    except ClientError as exc:
        err = exc.response["Error"]
        # a deleted configuration answers either not-found form, depending on whether its name is reused
        if err["Code"] != "NotFoundException" and err.get("Message") != "Configuration ARN does not exist.":
            raise


def _check_arn(ctx, name: str, arn) -> str:
    """Assert ``arn`` is this run's configuration ARN for ``name``; return its trailing id segment."""
    found = re.fullmatch(
        rf"arn:aws[a-z-]*:kafka:{re.escape(ctx.region)}:{ctx.account}:configuration/{re.escape(name)}/"
        r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}-\d+)",
        arn or "",
    )
    assert found, (
        "CreateConfiguration answered an ARN not of the form "
        f"arn:<partition>:kafka:<region>:<account>:configuration/<name>/<uuid>-<n> ({len(arn or '')} chars)"
    )
    return found.group(1)


def _refused(fn) -> tuple[int, str, str]:
    """(status, Code, Message) of the ClientError fn raises; an unexpected success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return (
            exc.response["ResponseMetadata"]["HTTPStatusCode"],
            exc.response["Error"]["Code"],
            exc.response["Error"].get("Message", ""),
        )
    raise AssertionError(f"the read was expected to be refused but returned revision {answer.get('Revision')!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeConfigurationRevision refuses revision 0, a negative revision and the one after the
    latest with BadRequestException, while revisions 1 and 2 read back what each wrote, and the refused
    reads leave the latest revision at 2.
    """
    msk = ctx.client("kafka")
    name = ctx.unique_name("sim2real-cfg-revrange-")
    made = msk.create_configuration(Name=name, KafkaVersions=["3.9.x"], ServerProperties=_FIRST)
    arn = made["Arn"]
    ctx.on_cleanup(lambda a=arn: _release(msk, a))
    _check_arn(ctx, name, arn)
    assert made["State"] == "ACTIVE", f"the configuration was created {made['State']!r}"
    latest = msk.update_configuration(Arn=arn, ServerProperties=_SECOND)["LatestRevision"]["Revision"]
    assert latest == 2, f"the update answered revision {latest!r}"

    for revision, body in ((1, _FIRST), (2, _SECOND)):
        read = msk.describe_configuration_revision(Arn=arn, Revision=revision)
        assert (read["Revision"], read["ServerProperties"]) == (revision, body), (
            f"revision {revision} read back as {read['Revision']!r} holding {read['ServerProperties']!r}"
        )

    for revision in (0, -1, latest + 1):
        got = _refused(lambda r=revision: msk.describe_configuration_revision(Arn=arn, Revision=r))
        assert got == _MISSING, f"revision {revision} was refused as {got!r}"

    after = msk.describe_configuration(Arn=arn)
    assert (after["State"], after["LatestRevision"]["Revision"]) == ("ACTIVE", 2), (
        f"after the refused reads the configuration is {after['State']!r} at "
        f"revision {after['LatestRevision']['Revision']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
