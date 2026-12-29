"""automl-job-v2-without-role-arn-rejected."""
from __future__ import annotations

import json

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "automl-job-v2-without-role-arn-rejected"
GROUP = "automl-role"
SERVICES = ["iam", "sagemaker"]

_NAME_PATTERN = "[a-zA-Z0-9](-*[a-zA-Z0-9]){0,31}"


def _teardown(undo, *not_found: str):
    """Run ``undo``; only the resource's own not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _answer(fn) -> tuple[str, str]:
    """The (code, message) a refused call returns; a call that succeeds raises."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _request(job: str, data_uri: str, out_uri: str) -> dict:
    """An image-classification AutoML V2 request with no RoleArn."""
    return {
        "AutoMLJobName": job,
        "AutoMLJobInputDataConfig": [{
            "ChannelType": "training", "ContentType": "image/png",
            "DataSource": {"S3DataSource": {"S3DataType": "S3Prefix", "S3Uri": data_uri}}}],
        "OutputDataConfig": {"S3OutputPath": out_uri},
        "AutoMLProblemTypeConfig": {"ImageClassificationJobConfig": {}},
        "Tags": [{"Key": "sim2real", "Value": CHECK}],
    }


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAutoMLJobV2 for image classification is refused when RoleArn is absent, naming only
    roleArn, while the same request carrying an IAM role ARN passes the role check; no job exists.

    Reference: https://docs.aws.amazon.com/sagemaker/latest/APIReference/API_CreateAutoMLJobV2.html
    """
    iam = ctx.client("iam")
    # The SDK refuses a missing required member itself; the request must reach SageMaker.
    sm = ctx.client("sagemaker", config=Config(parameter_validation=False))

    role = ctx.unique_name("sim2real-xsvc-amlrole-")
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "sagemaker.amazonaws.com"},
        "Action": "sts:AssumeRole"}]})
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    job = ctx.unique_name("sim2real-aml-")
    bucket = ctx.unique_name("sim2real-xsvc-amldata-").lower()
    base = _request(job, f"s3://{bucket}/images/", f"s3://{bucket}/output/")
    # Registered before any create call, so a job a target wrongly starts is stopped.
    ctx.on_cleanup(_teardown(lambda: sm.stop_auto_ml_job(AutoMLJobName=job), "ResourceNotFound"))

    bad_name = f"-{job}"
    control = _answer(lambda: sm.create_auto_ml_job_v2(
        **{**base, "AutoMLJobName": bad_name, "RoleArn": role_arn}))
    assert control == ("ValidationException", (
        f"1 validation error detected: Value '{bad_name}' at 'autoMLJobName' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: {_NAME_PATTERN}")), (
        f"the request with a role and only a bad job name answered {control!r}")

    refused = _answer(lambda: sm.create_auto_ml_job_v2(**base))
    assert refused == ("ValidationException", (
        "1 validation error detected: Value null at 'roleArn' failed to satisfy constraint: "
        "Member must not be null")), f"the request without RoleArn answered {refused!r}"

    absent = _answer(lambda: sm.describe_auto_ml_job_v2(AutoMLJobName=job))
    assert absent == ("ResourceNotFound", f"Amazon SageMaker can't find an AutoML job called {job}."), (
        f"DescribeAutoMLJobV2 for the refused job answered {absent!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
