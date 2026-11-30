"""ml-configuration-role-without-output-write-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "ml-configuration-role-without-output-write-rejected"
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


def _clear_bucket(s3, bucket: str) -> None:
    """Delete whatever objects the check's own bucket holds, then the bucket itself."""
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        objects = [{"Key": item["Key"]} for item in page.get("Contents", [])]
        if objects:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objects})
    s3.delete_bucket(Bucket=bucket)


def _put_answer(crml, membership: str, location: dict, waiting_on: str):
    """PutMLConfiguration's (code, message), or None on success, retried while the answer is
    the AccessDenied ``waiting_on`` message an IAM change still propagating produces."""
    delay = 2.0
    for attempt in range(10):
        try:
            crml.put_ml_configuration(membershipIdentifier=membership, defaultOutputLocation=location)
            return None
        except ClientError as exc:
            err = exc.response["Error"]
            answer = (err["Code"], err.get("Message", ""))
        if answer != ("AccessDeniedException", waiting_on) or attempt == 9:
            return answer
        time.sleep(delay)  # IAM propagation exposes no condition to poll
        delay = min(delay * 2, 20.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """PutMLConfiguration refuses an output role that cannot write the S3 prefix with
    AccessDeniedException, stores nothing, and accepts the same call once the role may write.

    Reference: https://docs.aws.amazon.com/cleanrooms-ml/latest/APIReference/API_PutMLConfiguration.html
    """
    rooms = ctx.client("cleanrooms")
    crml = ctx.client("cleanroomsml")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-behav-crml-deny-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda b=bucket: _clear_bucket(s3, b), "NoSuchBucket"))

    role = ctx.unique_name("sim2real-behav-crml-deny-")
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

    collaboration_id = rooms.create_collaboration(
        name=ctx.unique_name("sim2real-behav-crml-deny-"),
        description="single-member collaboration for output role refusal",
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
    ctx.on_cleanup(_teardown(
        lambda m=membership: crml.delete_ml_configuration(membershipIdentifier=m),
        "ResourceNotFoundException",
    ))

    uri = f"s3://{bucket}/lookalike/"
    location = {"destination": {"s3Destination": {"s3Uri": uri}}, "roleArn": role_arn}
    no_write = f"Role {role_arn} does not have write access to S3 URI {uri}."

    got = _put_answer(crml, membership, location, f"Service was not able to assume role {role_arn}.")
    assert got == ("AccessDeniedException", no_write), (
        f"a put naming a role with no S3 permission returned {got!r}"
    )
    try:
        stored = crml.get_ml_configuration(membershipIdentifier=membership)
    except ClientError as exc:
        stored = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    assert stored == (
        "ResourceNotFoundException",
        f"ML Configuration not found for membership ID: {membership}.",
    ), f"the refused put should store nothing, the read returned {stored!r}"

    grant = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "s3:PutObject",
                       "Resource": f"arn:aws:s3:::{bucket}/*"}],
    }
    iam.put_role_policy(RoleName=role, PolicyName="grant-write", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName="grant-write"), "NoSuchEntity"
    ))

    got = _put_answer(crml, membership, location, no_write)
    assert got is None, f"the identical put after granting s3:PutObject still returned {got!r}"
    read = crml.get_ml_configuration(membershipIdentifier=membership)
    assert read["defaultOutputLocation"] == location, (
        f"after the accepted put the configuration reads {read['defaultOutputLocation']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
