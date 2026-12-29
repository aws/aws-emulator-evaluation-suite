"""batch-segment-job-num-results-above-five-million-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-segment-job-num-results-above-five-million-rejected"
GROUP = "validation"
SERVICES = ["personalize", "s3"]

_USERS_PER_SEGMENT_MAX = 5_000_000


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


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an acceptance raises, quoting the answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, but it should be refused: {answer!r}")


def _empty_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if keys:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})


@tags(
    "axis:rejection",
    "cap:c1",
    "concern:negative-classes",
    "plane:control",
)
def run(ctx) -> None:
    """CreateBatchSegmentJob refuses numResults one above the 5 million users-per-segment maximum
    and -1 with InvalidInputException, while exactly 5 million with the same S3 input and output
    paths passes validation to the lookup of the solution version.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/API_CreateBatchSegmentJob.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    personalize = ctx.client("personalize")

    bucket = ctx.unique_name("sim2real-xsvc-seg-").lower()
    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    ctx.on_cleanup(_teardown(lambda b=bucket: _empty_bucket(s3, b), "NoSuchBucket"))
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    s3.put_bucket_tagging(
        Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]}
    )

    input_key = "segments/in.json"
    lines = "\n".join(json.dumps({"itemId": f"item-{i}"}) for i in range(3)) + "\n"
    s3.put_object(Bucket=bucket, Key=input_key, Body=lines.encode())
    output_prefix = "segments/out/"

    role_name = ctx.unique_name("sim2real-xsvc-seg-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "personalize.amazonaws.com"},
                "Action": "sts:AssumeRole",
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role_name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    access = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"],
                "Resource": [f"arn:{role_arn.split(':')[1]}:s3:::{bucket}",
                             f"arn:{role_arn.split(':')[1]}:s3:::{bucket}/*"],
            }
        ],
    }
    iam.put_role_policy(
        RoleName=role_name, PolicyName="segment-bucket", PolicyDocument=json.dumps(access)
    )
    ctx.on_cleanup(
        _teardown(
            lambda r=role_name: iam.delete_role_policy(RoleName=r, PolicyName="segment-bucket"),
            "NoSuchEntity",
        )
    )

    partition = role_arn.split(":")[1]
    solution = ctx.unique_name("sim2real-xsvc-nosol-")
    version_arn = (
        f"arn:{partition}:personalize:{ctx.region}:{ctx.account}:solution/{solution}/00000000"
    )

    def _create(num_results: int, job_name: str):
        return personalize.create_batch_segment_job(
            jobName=job_name,
            solutionVersionArn=version_arn,
            numResults=num_results,
            jobInput={"s3DataSource": {"path": f"s3://{bucket}/{input_key}"}},
            jobOutput={"s3DataDestination": {"path": f"s3://{bucket}/{output_prefix}"}},
            roleArn=role_arn,
            tags=[{"tagKey": "sim2real", "tagValue": CHECK}],
        )

    over_name = ctx.unique_name("sim2real-xsvc-seg-over-")
    over = _refusal(lambda: _create(_USERS_PER_SEGMENT_MAX + 1, over_name))
    expected_over = (
        "InvalidInputException",
        f"NumResults cannot be greater than {_USERS_PER_SEGMENT_MAX} or negative",
    )
    assert over == expected_over, (
        f"numResults {_USERS_PER_SEGMENT_MAX + 1} gave {over!r}, expected {expected_over!r}"
    )
    negative_name = ctx.unique_name("sim2real-xsvc-seg-neg-")
    negative = _refusal(lambda: _create(-1, negative_name))
    assert negative == expected_over, (
        f"numResults -1 gave {negative!r}, expected {expected_over!r}"
    )

    # The legal neighbour clears validation and reaches the solution-version lookup.
    at_name = ctx.unique_name("sim2real-xsvc-seg-at-")
    at = _refusal(lambda: _create(_USERS_PER_SEGMENT_MAX, at_name))
    expected_at = (
        "ResourceNotFoundException",
        f"The given solution does not exist: {version_arn}",
    )
    assert at == expected_at, (
        f"numResults {_USERS_PER_SEGMENT_MAX} gave {at!r}, expected {expected_at!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
