"""ml-configuration-put-replace-delete-round-trip."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ml-configuration-put-replace-delete-round-trip"
GROUP = "ml-configuration"
SERVICES = ["cleanroomsml"]
UUID = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")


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
    """(code, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    answer.pop("ResponseMetadata", None)
    raise AssertionError(f"expected a refusal, the call succeeded with {answer!r}")


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Remove every object the check's own bucket holds, then the bucket."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
    s3.delete_bucket(Bucket=bucket)


def _put_once_role_is_usable(crml, membership: str, location: dict, role_arn: str) -> None:
    """PutMLConfiguration, retried while the freshly created role is not yet assumable."""
    pending = f"Service was not able to assume role {role_arn}."
    delay = 2.0
    for _ in range(9):
        try:
            crml.put_ml_configuration(membershipIdentifier=membership, defaultOutputLocation=location)
            return
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "AccessDeniedException" or err.get("Message") != pending:
                raise
        time.sleep(delay)  # IAM propagation of the new role exposes no condition to poll
        delay = min(delay * 2, 20.0)
    crml.put_ml_configuration(membershipIdentifier=membership, defaultOutputLocation=location)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A membership's ML configuration reads back as put, a second put replaces it, and
    after DeleteMLConfiguration both the read and a repeated delete report it absent.

    Reference: https://docs.aws.amazon.com/cleanrooms-ml/latest/APIReference/API_PutMLConfiguration.html
    """
    rooms = ctx.client("cleanrooms")
    crml = ctx.client("cleanroomsml")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-crml-out-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_and_delete_bucket(s3, b), "NoSuchBucket"))

    role = ctx.unique_name("sim2real-behav-crml-out-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "cleanrooms-ml.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[-a-z]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"created role ARN {role_arn!r} does not name role {role!r} in this account"
    )
    write = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:PutObject",
                       "Resource": f"arn:aws:s3:::{bucket}/*"}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="write-output", PolicyDocument=json.dumps(write))
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="write-output"), "NoSuchEntity"
    ))

    collaboration_id = rooms.create_collaboration(
        name=ctx.unique_name("sim2real-behav-crml-mlconf-"),
        description="single-member collaboration for ML configuration",
        members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName="owner",
        queryLogStatus="DISABLED",
        tags={"sim2real": CHECK},
    )["collaboration"]["id"]
    assert UUID.fullmatch(collaboration_id), f"collaboration id {collaboration_id!r} is not a UUID"
    ctx.on_cleanup(_teardown(
        lambda cid=collaboration_id: rooms.delete_collaboration(collaborationIdentifier=cid),
        "ResourceNotFoundException",
    ))
    membership = rooms.create_membership(
        collaborationIdentifier=collaboration_id, queryLogStatus="DISABLED", tags={"sim2real": CHECK}
    )["membership"]["id"]
    assert UUID.fullmatch(membership), f"membership id {membership!r} is not a UUID"

    first_uri = f"s3://{bucket}/segments/"
    first = {"destination": {"s3Destination": {"s3Uri": first_uri}}, "roleArn": role_arn}
    _put_once_role_is_usable(crml, membership, first, role_arn)
    ctx.on_cleanup(_teardown(
        lambda m=membership: crml.delete_ml_configuration(membershipIdentifier=m),
        "ResourceNotFoundException",
    ))

    read = crml.get_ml_configuration(membershipIdentifier=membership)
    assert read["membershipIdentifier"] == membership, (
        f"configuration read names membership {read['membershipIdentifier']!r}, not the one put"
    )
    assert read["defaultOutputLocation"] == first, (
        f"configuration read back {read['defaultOutputLocation']!r}, expected {first!r}"
    )

    second_uri = f"s3://{bucket}/replaced/"
    second = {"destination": {"s3Destination": {"s3Uri": second_uri}}, "roleArn": role_arn}
    crml.put_ml_configuration(membershipIdentifier=membership, defaultOutputLocation=second)
    replaced = crml.get_ml_configuration(membershipIdentifier=membership)
    assert replaced["defaultOutputLocation"] == second, (
        f"after a second put the configuration reads {replaced['defaultOutputLocation']!r}, "
        f"expected {second!r}"
    )

    crml.delete_ml_configuration(membershipIdentifier=membership)
    gone = f"ML Configuration not found for membership ID: {membership}."
    got = _refusal(lambda: crml.get_ml_configuration(membershipIdentifier=membership))
    assert got == ("ResourceNotFoundException", gone), (
        f"reading the deleted configuration returned {got!r}"
    )
    got = _refusal(lambda: crml.delete_ml_configuration(membershipIdentifier=membership))
    assert got == ("ResourceNotFoundException", gone), (
        f"deleting the configuration a second time returned {got!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
