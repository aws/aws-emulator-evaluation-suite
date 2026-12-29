"""batch-segment-job-output-path-over-256-chars-rejected."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "batch-segment-job-output-path-over-256-chars-rejected"
GROUP = "batch-segment-jobs"
SERVICES = ["personalize", "s3"]

_INPUT_KEY = "segments/input/items.json"
_OUTPUT_PREFIX = "segments/output/"
_POLICY_NAME = "segment-job-bucket-access"
_PATH_MAX = 256


def _teardown(undo, *not_found):
    """Run undo(); only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError fn() raises; a call that succeeds fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBatchSegmentJob accepts an s3DataDestination path of 256 characters past validation and
    refuses one of 257 with a ValidationException naming jobOutput.s3DataDestination.path; the
    256-character path reaches the solution version lookup.

    Reference: https://docs.aws.amazon.com/personalize/latest/dg/API_CreateBatchSegmentJob.html
    Reference: https://docs.aws.amazon.com/personalize/latest/dg/API_S3DataConfig.html
    """
    pz = ctx.client("personalize")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-xsvc-pzseg-len-").lower()[:63].rstrip("-")
    create_args = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        create_args["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create_args)
    ctx.on_cleanup(_teardown(lambda b=bucket: s3.delete_bucket(Bucket=b), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_INPUT_KEY, Body=b'{"itemId": "lamp-01"}\n{"itemId": "desk-07"}\n')
    ctx.on_cleanup(_teardown(lambda b=bucket: s3.delete_object(Bucket=b, Key=_INPUT_KEY), "NoSuchBucket"))

    role_name = ctx.unique_name("sim2real-xsvc-pzseg-len-role-")[:64]
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "personalize.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role_name: iam.delete_role(RoleName=r), "NoSuchEntity"))
    match = re.fullmatch(rf"arn:(aws[a-z-]*):iam::{ctx.account}:role/{re.escape(role_name)}", role_arn)
    assert match, f"CreateRole returned an ARN of an unexpected form: {role_arn!r}"
    partition = match.group(1)
    bucket_arn = f"arn:{partition}:s3:::{bucket}"
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName=_POLICY_NAME,
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:ListBucket", "s3:PutObject"],
                "Resource": [bucket_arn, f"{bucket_arn}/*"],
            }],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda r=role_name: iam.delete_role_policy(RoleName=r, PolicyName=_POLICY_NAME), "NoSuchEntity"))
    s3.put_bucket_policy(Bucket=bucket, Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "personalize.amazonaws.com"},
            "Action": ["s3:GetObject", "s3:ListBucket", "s3:PutObject"],
            "Resource": [bucket_arn, f"{bucket_arn}/*"],
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }))

    # No solution version is ever trained here: the one named does not exist, so a request that
    # passes validation stops at the solution lookup and no job is started.
    solution = ctx.unique_name("sim2real-xsvc-pzseg-len-sol-")[:60]
    solution_version_arn = f"arn:{partition}:personalize:{ctx.region}:{ctx.account}:solution/{solution}/0a1b2c3d"
    source = {"s3DataSource": {"path": f"s3://{bucket}/{_INPUT_KEY}"}}
    stem = f"s3://{bucket}/{_OUTPUT_PREFIX}"
    at_limit = stem + "p" * (_PATH_MAX - len(stem) - 1) + "/"
    past_limit = stem + "p" * (_PATH_MAX - len(stem)) + "/"
    assert (len(at_limit), len(past_limit)) == (_PATH_MAX, _PATH_MAX + 1), (len(at_limit), len(past_limit))

    control_name = ctx.unique_name("sim2real-xsvc-pzseg-256-")[:63]
    control = _refusal(lambda: pz.create_batch_segment_job(
        jobName=control_name,
        solutionVersionArn=solution_version_arn,
        roleArn=role_arn,
        jobInput=source,
        jobOutput={"s3DataDestination": {"path": at_limit}},
    ))
    assert control == (
        "ResourceNotFoundException", f"The given solution does not exist: {solution_version_arn}",
    ), f"an output path of {_PATH_MAX} characters did not reach the solution lookup: {control!r}"

    refused_name = ctx.unique_name("sim2real-xsvc-pzseg-257-")[:63]
    refused = _refusal(lambda: pz.create_batch_segment_job(
        jobName=refused_name,
        solutionVersionArn=solution_version_arn,
        roleArn=role_arn,
        jobInput=source,
        jobOutput={"s3DataDestination": {"path": past_limit}},
    ))
    assert refused == (
        "ValidationException",
        "1 validation error detected: Value at 'jobOutput.s3DataDestination.path' failed to satisfy "
        f"constraint: Member must have length less than or equal to {_PATH_MAX}",
    ), f"an output path one past the length limit was not refused: {refused!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
