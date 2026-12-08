"""update-association-output-bucket-that-does-not-exist-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-association-output-bucket-that-does-not-exist-rejected"
GROUP = "state-manager"
SERVICES = ["ssm"]

_ID_SHAPE = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_SCHEDULE = "cron(45 1 ? * TUE *)"
_DOC = {
    "schemaVersion": "2.2",
    "description": "Prints the hostname of the node.",
    "mainSteps": [{"action": "aws:runShellScript", "name": "host",
                   "inputs": {"runCommand": ["hostname"]}}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _read_at_version(ctx, ssm, assoc_id: str, version: str) -> dict:
    """DescribeAssociation polled until it reports ``version``; reads may trail a write."""
    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(5.0, min(60.0, left - 60.0)))
    while True:
        desc = ssm.describe_association(AssociationId=assoc_id)["AssociationDescription"]
        if desc["AssociationVersion"] == version:
            return desc
        assert time.monotonic() < deadline, (
            f"DescribeAssociation still reports version {desc['AssociationVersion']!r}, "
            f"not {version!r}")
        time.sleep(2)


def _empty_bucket_then_delete(s3, bucket: str) -> None:
    listed = s3.list_objects_v2(Bucket=bucket).get("Contents", [])
    for obj in listed:
        s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateAssociation refuses an S3 output bucket that does not exist with InvalidOutputLocation,
    stores nothing, and the same update naming the association's own bucket succeeds as version 2.
    """
    ssm = ctx.client("ssm")
    s3 = ctx.client("s3")
    tag = [{"Key": "sim2real", "Value": CHECK}]

    bucket = ctx.unique_name("sim2real-behav-ssm-out-").lower()
    spec = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        spec["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**spec)
    ctx.on_cleanup(_teardown(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": tag})

    doc = ctx.unique_name("sim2real-behav-ssm-outdoc-")
    ssm.create_document(Name=doc, DocumentType="Command", DocumentFormat="JSON",
                        Content=json.dumps(_DOC), Tags=tag)
    ctx.on_cleanup(_teardown(lambda: ssm.delete_document(Name=doc), "InvalidDocument"))

    targets = [{"Key": "tag:sim2real-fleet", "Values": [ctx.unique_name("sim2real-behav-none-")]}]
    own = {"OutputS3BucketName": bucket, "OutputS3KeyPrefix": "first"}
    created = ssm.create_association(
        Name=doc, Targets=targets, ScheduleExpression=_SCHEDULE, ApplyOnlyAtCronInterval=True,
        OutputLocation={"S3Location": own}, Tags=tag,
    )["AssociationDescription"]
    assoc_id = created["AssociationId"]
    ctx.on_cleanup(_teardown(lambda: ssm.delete_association(AssociationId=assoc_id),
                             "AssociationDoesNotExist"))
    assert _ID_SHAPE.match(assoc_id), f"AssociationId has an unexpected shape: {assoc_id!r}"
    assert created["AssociationVersion"] == "1", (
        f"a new association is version {created['AssociationVersion']!r}, expected '1'")
    assert created.get("OutputLocation") == {"S3Location": own}, (
        f"create echoed output location {created.get('OutputLocation')!r}, expected {own!r}")

    missing = ctx.unique_name("sim2real-behav-ssm-nobucket-").lower()
    got = _refusal(lambda: ssm.update_association(
        AssociationId=assoc_id, Name=doc, Targets=targets, ScheduleExpression=_SCHEDULE,
        ApplyOnlyAtCronInterval=True,
        OutputLocation={"S3Location": {"OutputS3BucketName": missing,
                                       "OutputS3KeyPrefix": "second"}},
    ))
    assert got == ("InvalidOutputLocation", ""), (
        f"an output bucket that does not exist gave {got!r}, "
        "expected ('InvalidOutputLocation', '') with no message")

    after_refusal = ssm.describe_association(AssociationId=assoc_id)["AssociationDescription"]
    assert after_refusal["AssociationVersion"] == "1", (
        f"the refused update moved the version to {after_refusal['AssociationVersion']!r}")
    assert after_refusal.get("OutputLocation") == {"S3Location": own}, (
        f"after the refusal the output location reads {after_refusal.get('OutputLocation')!r}, "
        f"expected the unchanged {own!r}")

    moved = {"OutputS3BucketName": bucket, "OutputS3KeyPrefix": "second"}
    updated = ssm.update_association(
        AssociationId=assoc_id, Name=doc, Targets=targets, ScheduleExpression=_SCHEDULE,
        ApplyOnlyAtCronInterval=True, OutputLocation={"S3Location": moved},
    )["AssociationDescription"]
    assert updated["AssociationVersion"] == "2", (
        f"the legal update produced version {updated['AssociationVersion']!r}, expected '2'")
    assert updated.get("OutputLocation") == {"S3Location": moved}, (
        f"the legal update echoed {updated.get('OutputLocation')!r}, expected {moved!r}")

    final = _read_at_version(ctx, ssm, assoc_id, "2")
    assert final.get("OutputLocation") == {"S3Location": moved}, (
        f"after the legal update the output location reads {final.get('OutputLocation')!r}, "
        f"expected {moved!r}")
    versions = ssm.list_association_versions(AssociationId=assoc_id)["AssociationVersions"]
    numbers = sorted(v["AssociationVersion"] for v in versions)
    assert numbers == ["1", "2"], (
        f"the association lists versions {numbers!r}; only the create and the legal update count")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
