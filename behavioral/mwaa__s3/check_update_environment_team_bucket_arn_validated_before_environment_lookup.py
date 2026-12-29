"""update-environment-team-bucket-arn-validated-before-environment-lookup."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-environment-team-bucket-arn-validated-before-environment-lookup"
GROUP = "validation"
SERVICES = ["mwaa", "s3"]

TEAM = "crew-east"
BUCKET_ARN_RULE = r"arn:aws(-[a-z]+)*:s3:::[a-z0-9.\-]+"


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateEnvironment checks a Teams.AddOrUpdate entry's SourceBucketArn before it looks the
    environment up: an underscore bucket name S3 also refuses is a ValidationException, while the
    ARN of a bucket S3 created reaches the lookup and is answered with ResourceNotFoundException.

    Reference: https://docs.aws.amazon.com/mwaa/latest/API/API_UpdateTeamsInput.html
    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/bucketnamingrules.html
    """
    mwaa = ctx.client("mwaa", config=Config(parameter_validation=False))
    s3 = ctx.client("s3")
    owned = ctx.unique_name("sim2real-xsvc-addteam-").lower()
    underscored = ctx.unique_name("sim2real_xsvc_addteam_").lower()
    env_name = ctx.unique_name("sim2real-xsvc-addteam-env-")

    s3.create_bucket(Bucket=owned, **_placement(ctx.region))
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=owned), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=owned, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    region_seen = s3.head_bucket(Bucket=owned)["BucketRegion"]
    assert region_seen == ctx.region, f"HeadBucket placed the created bucket in {region_seen!r}"

    ctx.on_cleanup(
        _teardown(lambda: s3.delete_bucket(Bucket=underscored), "NoSuchBucket", "InvalidBucketName")
    )
    s3_answer = _code_and_message(
        lambda: s3.create_bucket(
            Bucket=underscored, **_placement(ctx.region)
        )
    )
    assert s3_answer == ("InvalidBucketName", "The specified bucket is not valid."), (
        f"CreateBucket with an underscore name answered {s3_answer!r}"
    )

    bad_arn = f"arn:aws:s3:::{underscored}"
    refused = _code_and_message(
        lambda: mwaa.update_environment(
            Name=env_name,
            Teams={"AddOrUpdate": {TEAM: {"SourceBucketArn": bad_arn, "DagS3Path": f"teams/{TEAM}/"}}},
        )
    )
    assert refused == (
        "ValidationException",
        f"1 validation error detected: Value '{bad_arn}' at "
        f"'teams.addOrUpdate.{TEAM}.member.sourceBucketArn' failed to satisfy constraint: "
        f"Member must satisfy regular expression pattern: {BUCKET_ARN_RULE}",
    ), f"UpdateEnvironment with an underscore team bucket answered {refused!r}"

    # Legal neighbour: the created bucket's ARN passes validation and the unknown name is reported.
    lookup = _code_and_message(
        lambda: mwaa.update_environment(
            Name=env_name,
            Teams={
                "AddOrUpdate": {TEAM: {"SourceBucketArn": f"arn:aws:s3:::{owned}", "DagS3Path": f"teams/{TEAM}/"}}
            },
        )
    )
    assert lookup == ("ResourceNotFoundException", f"Environment {env_name} not found."), (
        f"UpdateEnvironment with the created bucket answered {lookup!r}"
    )

    after = _code_and_message(lambda: mwaa.get_environment(Name=env_name))
    assert after == ("ResourceNotFoundException", f"Environment {env_name} not found."), (
        f"GetEnvironment answered {after!r}"
    )


def _teardown(undo, *not_found):
    """A cleanup where any code but the named not-found ones raises."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _code_and_message(call):
    """The (code, message) call() is refused with; an accepted call raises."""
    try:
        accepted = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, got {accepted!r}")


def _placement(region):
    """CreateBucket placement arguments: us-east-1 takes no LocationConstraint."""
    if region == "us-east-1":
        return {}
    return {"CreateBucketConfiguration": {"LocationConstraint": region}}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
