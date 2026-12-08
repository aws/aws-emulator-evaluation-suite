"""describe-snapshot-copy-grants-rejects-a-name-with-a-marker."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-snapshot-copy-grants-rejects-a-name-with-a-marker"
GROUP = "pagination"
SERVICES = ["redshift"]

_KEY_ARN = re.compile(r"^arn:aws[a-z-]*:kms:[a-z0-9-]+:\d{12}:key/[0-9a-f-]{36}$")
_MARKER = "sim2real-continuation"


def _refusal(fn):
    """(code, message) of the error ``fn`` raises; an unexpected success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _quiet_delete(undo, code):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise

    return run_undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DescribeSnapshotCopyGrants refuses a grant name sent together with a Marker as
    InvalidParameterCombination, while the same name alone is accepted before and after.
    """
    rs = ctx.client("redshift")
    kms = ctx.client("kms")

    key_arn = kms.create_key(
        Description="sim2real copy grant marker combination",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    assert _KEY_ARN.match(key_arn), f"CreateKey returned an ARN of unexpected shape: {key_arn!r}"
    ctx.on_cleanup(lambda k=key_arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))

    name = ctx.unique_name("sim2real-cgm-")
    rs.create_snapshot_copy_grant(
        SnapshotCopyGrantName=name, KmsKeyId=key_arn, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_quiet_delete(
        lambda n=name: rs.delete_snapshot_copy_grant(SnapshotCopyGrantName=n),
        "SnapshotCopyGrantNotFoundFault",
    ))

    by_name = rs.describe_snapshot_copy_grants(SnapshotCopyGrantName=name)["SnapshotCopyGrants"]
    assert [(g["SnapshotCopyGrantName"], g["KmsKeyId"]) for g in by_name] == [(name, key_arn)], (
        f"looking the grant up by name returned {by_name!r}"
    )

    got = _refusal(
        lambda: rs.describe_snapshot_copy_grants(SnapshotCopyGrantName=name, Marker=_MARKER)
    )
    assert got == (
        "InvalidParameterCombination",
        "SnapshotCopyGrantName and Marker cannot both be provided.",
    ), f"a name with a Marker was refused as {got!r}"

    # Dropping the Marker from the refused request makes it succeed again.
    again = rs.describe_snapshot_copy_grants(SnapshotCopyGrantName=name)["SnapshotCopyGrants"]
    assert [g["SnapshotCopyGrantName"] for g in again] == [name], (
        f"the same lookup without a Marker returned {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
