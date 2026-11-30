"""ml-configuration-put-replaces-and-delete-clears."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ml-configuration-put-replaces-and-delete-clears"
GROUP = "ml-configuration"
SERVICES = ["cleanroomsml"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "cleanrooms-ml.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})


_UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _role(ctx, iam, label: str) -> tuple[str, str]:
    """(name, ARN) of a new role the service may assume; the ARN is checked against the name."""
    name = ctx.unique_name(f"sim2real-crml-{label}-")
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=_TRUST, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert arn == f"arn:aws:iam::{ctx.account}:role/{name}", f"role ARN has an unexpected shape: {arn!r}"
    return name, arn


def _remove_bucket(s3, bucket: str) -> None:
    """Delete the check's bucket after removing every object version the service wrote into it."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _put(crml, membership_id: str, location: dict) -> None:
    """PutMLConfiguration, retrying only while a just-created role or its policy is propagating."""
    for attempt in range(8):
        try:
            crml.put_ml_configuration(membershipIdentifier=membership_id, defaultOutputLocation=location)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))


def _body(response: dict) -> dict:
    return {k: v for k, v in response.items() if k != "ResponseMetadata"}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A membership's ML configuration is absent until put, a read returns exactly what was put,
    a second put without a destination replaces the whole location, and a delete clears it.
    """
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    cr = ctx.client("cleanrooms")
    crml = ctx.client("cleanroomsml")

    bucket = ctx.unique_name("sim2real-crml-mlcfg-")
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda: _remove_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    first_name, first_role = _role(ctx, iam, "mlcfg-a")
    iam.put_role_policy(
        RoleName=first_name,
        PolicyName="sim2real-mlcfg-output",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": "s3:PutObject", "Resource": f"arn:aws:s3:::{bucket}/*"},
                {"Effect": "Allow", "Action": ["s3:GetBucketLocation", "s3:ListBucket"],
                 "Resource": f"arn:aws:s3:::{bucket}"},
            ],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=first_name, PolicyName="sim2real-mlcfg-output"),
        "NoSuchEntity"))
    _, second_role = _role(ctx, iam, "mlcfg-b")
    output_uri = f"s3://{bucket}/ml-output/"

    collab_id = cr.create_collaboration(
        name=ctx.unique_name("sim2real-crml-mlcfg-"),
        description="sim2real ml configuration",
        members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="mlcfg",
        queryLogStatus="DISABLED",
        tags={"sim2real": CHECK},
    )["collaboration"]["id"]
    ctx.on_cleanup(_teardown(
        lambda: cr.delete_collaboration(collaborationIdentifier=collab_id), "ResourceNotFoundException"))
    assert _UUID.fullmatch(collab_id), f"collaboration id is not a lowercase UUID: {collab_id!r}"
    mid = cr.create_membership(
        collaborationIdentifier=collab_id, queryLogStatus="DISABLED", tags={"sim2real": CHECK}
    )["membership"]["id"]
    assert _UUID.fullmatch(mid), f"membership id is not a lowercase UUID: {mid!r}"
    missing = ("ResourceNotFoundException", f"ML Configuration not found for membership ID: {mid}.")

    before = _refusal(lambda: crml.get_ml_configuration(membershipIdentifier=mid))
    assert before == missing, f"a membership with no ML configuration answered {before!r}"

    first_location = {"roleArn": first_role, "destination": {"s3Destination": {"s3Uri": output_uri}}}
    _put(crml, mid, first_location)
    ctx.on_cleanup(_teardown(
        lambda: crml.delete_ml_configuration(membershipIdentifier=mid), "ResourceNotFoundException"))
    first = _body(crml.get_ml_configuration(membershipIdentifier=mid))
    assert first == {"membershipIdentifier": mid, "defaultOutputLocation": first_location}, (
        f"expected the read to carry the membership, the first role and its S3 destination, got {first!r}")

    _put(crml, mid, {"roleArn": second_role})
    second = _body(crml.get_ml_configuration(membershipIdentifier=mid))
    assert second == {"membershipIdentifier": mid, "defaultOutputLocation": {"roleArn": second_role}}, (
        f"expected the second put to replace the whole location, dropping the S3 destination, got {second!r}")

    crml.delete_ml_configuration(membershipIdentifier=mid)
    after = _refusal(lambda: crml.get_ml_configuration(membershipIdentifier=mid))
    assert after == missing, f"the read after the delete answered {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
