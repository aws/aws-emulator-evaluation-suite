"""auto-version-without-a-retry-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "auto-version-without-a-retry-rejected"
GROUP = "job-auto-version"
SERVICES = ["glue"]

_LABEL = {"sim2real": "glue-auto-version-retry"}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises, quoting it."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call answered {got!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Automatic version upgrades need a retry to fall back on: GlueVersion auto with MaxRetries 0
    is refused on create and on update, while the same job with MaxRetries 1 is accepted.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/auto-version-upgrades.html
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    bucket = ctx.unique_name("sim2real-behav-glue-retry-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="etl/merge.py", Body=b"print('merge')\n")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key="etl/merge.py"), "NoSuchBucket"))

    role = ctx.unique_name("sim2real-behav-glue-retry-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": "glue-auto-version-retry"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    read_etl = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:{partition}:s3:::{bucket}/etl/*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="read-etl", PolicyDocument=json.dumps(read_etl))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-etl"),
                             "NoSuchEntity"))
    # fixed-wait: IAM propagation; no read reports when Glue can assume a new role
    time.sleep(10)

    shape = {"Role": role_arn, "WorkerType": "G.1X", "NumberOfWorkers": 2,
             "Command": {"Name": "glueetl", "ScriptLocation": f"s3://{bucket}/etl/merge.py",
                         "PythonVersion": "3"}}

    job = ctx.unique_name("sim2real-behav-glue-retry-")
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))
    refused = _refusal(lambda: glue.create_job(Name=job, GlueVersion="auto", MaxRetries=0, Tags=_LABEL, **shape))
    assert refused == ("InvalidInputException", 'MaxRetries must be >= 1 when GlueVersion is "auto".'), f"creating an auto job with MaxRetries 0 gave {refused!r}"
    absent = _refusal(lambda: glue.get_job(JobName=job))
    assert absent == ("EntityNotFoundException", "Job not found."), (
        f"the refused job reads back as {absent!r}"
    )

    glue.create_job(Name=job, GlueVersion="auto", MaxRetries=1, Tags=_LABEL, **shape)
    made = glue.get_job(JobName=job)["Job"]
    assert (made["GlueVersion"], made["MaxRetries"]) == ("auto", 1), (
        f"the job with one retry reads GlueVersion/MaxRetries {made['GlueVersion']!r}/{made['MaxRetries']!r}"
    )

    dropped = _refusal(lambda: glue.update_job(
        JobName=job, JobUpdate={"GlueVersion": "auto", "MaxRetries": 0, **shape}))
    assert dropped == ("InvalidInputException", 'MaxRetries must be >= 1 when GlueVersion is "auto".'), f"dropping the retry on an auto job gave {dropped!r}"
    kept = glue.get_job(JobName=job)["Job"]
    assert kept["MaxRetries"] == 1, f"the refused update left MaxRetries {kept['MaxRetries']!r}"

    glue.update_job(JobName=job, JobUpdate={"GlueVersion": "auto", "MaxRetries": 2, **shape})
    raised = glue.get_job(JobName=job)["Job"]
    assert raised["MaxRetries"] == 2, f"the accepted update left MaxRetries {raised['MaxRetries']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
