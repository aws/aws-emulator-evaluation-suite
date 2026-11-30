"""trained-model-export-without-model-output-ability-rejected."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "trained-model-export-without-model-output-ability-rejected"
GROUP = "member-abilities"
SERVICES = ["cleanroomsml"]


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


def _put_ml_configuration(crml, membership_id: str, role_arn: str, s3_uri: str) -> None:
    """PutMLConfiguration, retrying only while a just-created role is still propagating."""
    for attempt in range(8):
        try:
            crml.put_ml_configuration(
                membershipIdentifier=membership_id,
                defaultOutputLocation={"roleArn": role_arn, "destination": {"s3Destination": {"s3Uri": s3_uri}}},
            )
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))


def _empty_and_delete_bucket(s3, bucket: str) -> None:
    """Delete the check's bucket, first removing anything the service wrote into it."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _refusal_after_propagation(fn) -> tuple[str, str]:
    """Like ``_refusal``, but waits out the write-access denial a just-granted role policy gives."""
    answer = _refusal(fn)
    for attempt in range(7):
        if answer[0] != "AccessDeniedException" or "does not have write access" not in answer[1]:
            break
        time.sleep(min(2 ** attempt, 15))
        answer = _refusal(fn)
    return answer


def _collaboration(ctx, cr, label: str, ml_abilities: list[str]) -> tuple[str, str]:
    """(collaboration id, membership id) for a single-member collaboration of this account."""
    extra = {"creatorMLMemberAbilities": {"customMLMemberAbilities": ml_abilities}} if ml_abilities else {}
    collab_id = cr.create_collaboration(
        name=ctx.unique_name(f"sim2real-crml-{label}-"),
        description="sim2real model output ability",
        members=[],
        creatorMemberAbilities=["CAN_QUERY", "CAN_RECEIVE_RESULTS"],
        creatorDisplayName=label,
        queryLogStatus="DISABLED",
        tags={"sim2real": CHECK},
        **extra,
    )["collaboration"]["id"]
    ctx.on_cleanup(_teardown(
        lambda cid=collab_id: cr.delete_collaboration(collaborationIdentifier=cid),
        "ResourceNotFoundException",
    ))
    assert _UUID.fullmatch(collab_id), f"collaboration id is not a lowercase UUID: {collab_id!r}"
    membership_id = cr.create_membership(
        collaborationIdentifier=collab_id, queryLogStatus="DISABLED", tags={"sim2real": CHECK}
    )["membership"]["id"]
    assert _UUID.fullmatch(membership_id), f"membership id is not a lowercase UUID: {membership_id!r}"
    return collab_id, membership_id


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A trained model export passes its gates in order: the CAN_RECEIVE_MODEL_OUTPUT ability, then
    an ML configuration, then the model lookup; each refusal names its gate and records no job.
    """
    iam = ctx.client("iam")
    s3 = ctx.client("s3")
    cr = ctx.client("cleanrooms")
    crml = ctx.client("cleanroomsml")

    plain_collab, plain = _collaboration(ctx, cr, "plain", [])
    able_collab, able = _collaboration(ctx, cr, "able", ["CAN_RECEIVE_MODEL_OUTPUT"])

    model_id = str(uuid.uuid4())
    prefix = f"arn:aws:cleanrooms-ml:{ctx.region}:{ctx.account}:membership"
    output = {"members": [{"accountId": ctx.account}]}
    name = ctx.unique_name("sim2real-crml-export-")

    refused = _refusal(lambda: crml.start_trained_model_export_job(
        name=name, membershipIdentifier=plain,
        trainedModelArn=f"{prefix}/{plain}/trained-model/{model_id}",
        outputConfiguration=output))
    assert refused == (
        "ValidationException",
        f"Account {ctx.account} with membership ID {plain} does not have CAN_RECEIVE_MODEL_OUTPUT member ability.",
    ), f"export by a member without the model output ability answered {refused!r}"

    able_arn = f"{prefix}/{able}/trained-model/{model_id}"
    unconfigured = _refusal(lambda: crml.start_trained_model_export_job(
        name=name, membershipIdentifier=able, trainedModelArn=able_arn, outputConfiguration=output))
    assert unconfigured == (
        "ValidationException",
        f"Account {ctx.account} with membership ID {able} does not have a valid ML Configuration setup.",
    ), f"export by an able member with no ML configuration answered {unconfigured!r}"

    role_name = ctx.unique_name("sim2real-crml-export-role-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "cleanrooms-ml.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert role_arn == f"arn:aws:iam::{ctx.account}:role/{role_name}", (
        f"role ARN has an unexpected shape: {role_arn!r}")
    bucket = ctx.unique_name("sim2real-crml-export-")
    placement = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **placement)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    policy_name = "sim2real-crml-model-output"
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName=policy_name,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {"Effect": "Allow", "Action": ["s3:PutObject"], "Resource": f"arn:aws:s3:::{bucket}/*"},
                {"Effect": "Allow", "Action": ["s3:ListBucket", "s3:GetBucketLocation"],
                 "Resource": f"arn:aws:s3:::{bucket}"},
            ],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=policy_name), "NoSuchEntity"))
    _put_ml_configuration(crml, able, role_arn, f"s3://{bucket}/models/")
    ctx.on_cleanup(_teardown(
        lambda: crml.delete_ml_configuration(membershipIdentifier=able), "ResourceNotFoundException"))

    control = _refusal_after_propagation(lambda: crml.start_trained_model_export_job(
        name=name, membershipIdentifier=able, trainedModelArn=able_arn, outputConfiguration=output))
    assert control == (
        "ResourceNotFoundException",
        f"Trained Model: {able_arn} not found.",
    ), f"export by an able, configured member answered {control!r}"

    for collab_id, mid in ((plain_collab, plain), (able_collab, able)):
        jobs = crml.list_collaboration_trained_model_export_jobs(
            collaborationIdentifier=collab_id, trainedModelArn=f"{prefix}/{mid}/trained-model/{model_id}")
        assert jobs["collaborationTrainedModelExportJobs"] == [], (
            f"expected no export job after the refusals, got {jobs['collaborationTrainedModelExportJobs']!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
