"""auto-version-on-python-shell-job-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "auto-version-on-python-shell-job-rejected"
GROUP = "job-auto-version"
SERVICES = ["glue"]

_LABEL = {"sim2real": "glue-auto-version-shell"}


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
    """Automatic version upgrades cover Spark ETL jobs only: a Python shell job is refused
    GlueVersion auto, on create and on update, while a Spark job beside it is accepted.

    Reference: https://docs.aws.amazon.com/glue/latest/dg/auto-version-upgrades.html
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    bucket = ctx.unique_name("sim2real-behav-glue-shell-")
    s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_object(Bucket=bucket, Key="tasks/report.py", Body=b"print('report')\n")
    ctx.on_cleanup(_teardown(lambda: s3.delete_object(Bucket=bucket, Key="tasks/report.py"), "NoSuchBucket"))
    script = f"s3://{bucket}/tasks/report.py"

    role = ctx.unique_name("sim2real-behav-glue-shell-")
    trust = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"Service": "glue.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": "glue-auto-version-shell"}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    read_tasks = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "s3:GetObject", "Resource": f"arn:{partition}:s3:::{bucket}/tasks/*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="read-tasks", PolicyDocument=json.dumps(read_tasks))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-tasks"),
                             "NoSuchEntity"))
    # fixed-wait: IAM propagation; no read reports when Glue can assume a new role
    time.sleep(10)

    spark = ctx.unique_name("sim2real-behav-glue-shell-")
    glue.create_job(Name=spark, Role=role_arn, GlueVersion="auto", MaxRetries=1, Tags=_LABEL,
                    WorkerType="G.1X", NumberOfWorkers=2,
                    Command={"Name": "glueetl", "ScriptLocation": script, "PythonVersion": "3"})
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=spark), "EntityNotFoundException"))
    accepted = glue.get_job(JobName=spark)["Job"]
    assert accepted["GlueVersion"] == "auto", f"the Spark job reads GlueVersion {accepted['GlueVersion']!r}"

    shell = ctx.unique_name("sim2real-behav-glue-shell-")
    shell_cmd = {"Name": "pythonshell", "ScriptLocation": script, "PythonVersion": "3.9"}
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=shell), "EntityNotFoundException"))
    refused = _refusal(lambda: glue.create_job(Name=shell, Role=role_arn, GlueVersion="auto", MaxRetries=1,
                                               MaxCapacity=0.0625, Command=shell_cmd, Tags=_LABEL))
    assert refused == ("InvalidInputException", 'GlueVersion "auto" is only supported for Glue ETL jobs.'), f"creating a Python shell job on auto gave {refused!r}"
    absent = _refusal(lambda: glue.get_job(JobName=shell))
    assert absent == ("EntityNotFoundException", "Job not found."), (
        f"the refused Python shell job reads back as {absent!r}"
    )

    glue.create_job(Name=shell, Role=role_arn, GlueVersion="3.0", MaxRetries=1, MaxCapacity=0.0625,
                    Command=shell_cmd, Tags=_LABEL)
    update = {"Role": role_arn, "MaxRetries": 1, "MaxCapacity": 0.0625, "Command": shell_cmd}
    moved = _refusal(lambda: glue.update_job(JobName=shell, JobUpdate={"GlueVersion": "auto", **update}))
    assert moved == ("InvalidInputException", 'GlueVersion "auto" is only supported for Glue ETL jobs.'), f"updating a Python shell job to auto gave {moved!r}"
    kept = glue.get_job(JobName=shell)["Job"]
    assert kept["GlueVersion"] == "3.0", f"the refused update left GlueVersion {kept['GlueVersion']!r}"
    assert kept.get("AutoUpgradeMetadata") is None, (
        f"the refused update left upgrade metadata {kept['AutoUpgradeMetadata']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
