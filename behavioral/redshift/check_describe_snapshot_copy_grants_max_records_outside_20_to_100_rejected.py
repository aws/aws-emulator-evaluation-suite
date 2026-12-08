"""describe-snapshot-copy-grants-max-records-outside-20-to-100-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-snapshot-copy-grants-max-records-outside-20-to-100-rejected"
GROUP = "pagination"
SERVICES = ["redshift"]

_KEY_ARN = re.compile(r"^arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:key/[0-9a-f-]{36}$")
_BOUNDS_MESSAGE = "Invalid value for max records. Must be between 20 and 100"


def _refused_with(fn):
    """The (code, message) pair ``fn`` is refused with; raises if ``fn`` succeeds."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, got a response: {answer!r}")


def _drop_grant(rs, name):
    def undo():
        try:
            rs.delete_snapshot_copy_grant(SnapshotCopyGrantName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "SnapshotCopyGrantNotFoundFault":
                raise

    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeSnapshotCopyGrants serves MaxRecords 20 and 100 and refuses 19 and 101 with
    InvalidParameterValue: both ends of the documented 20-100 page size are enforced.
    """
    rs = ctx.client("redshift")
    kms = ctx.client("kms")

    key_arn = kms.create_key(
        Description="sim2real copy grant page size bounds",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    assert _KEY_ARN.match(key_arn), f"CreateKey returned an ARN of unexpected shape: {key_arn!r}"
    ctx.on_cleanup(lambda k=key_arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))

    tag_value = ctx.unique_name("sim2real-cgb-")
    name = ctx.unique_name("sim2real-cgb-")
    rs.create_snapshot_copy_grant(
        SnapshotCopyGrantName=name, KmsKeyId=key_arn, Tags=[{"Key": "sim2real", "Value": tag_value}]
    )
    ctx.on_cleanup(_drop_grant(rs, name))

    def listing(size):
        return rs.describe_snapshot_copy_grants(
            MaxRecords=size, TagKeys=["sim2real"], TagValues=[tag_value]
        )

    for size in (20, 100):
        listed = [g["SnapshotCopyGrantName"] for g in listing(size)["SnapshotCopyGrants"]]
        assert listed == [name], f"MaxRecords={size} listed {listed!r}, expected only {name!r}"

    for size in (19, 101):
        got = _refused_with(lambda s=size: listing(s))
        assert got == ("InvalidParameterValue", _BOUNDS_MESSAGE), (
            f"MaxRecords={size} was answered {got!r}"
        )

    # The refusals left the grant as it was: an independent read by name still finds it.
    still = rs.describe_snapshot_copy_grants(SnapshotCopyGrantName=name)["SnapshotCopyGrants"]
    assert [(g["SnapshotCopyGrantName"], g["KmsKeyId"]) for g in still] == [(name, key_arn)], (
        f"the grant read back as {still!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
