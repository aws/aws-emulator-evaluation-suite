"""update-job-from-codecommit-applies-repository-definition."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-job-from-codecommit-applies-repository-definition"
GROUP = "source-control"
SERVICES = ["glue", "codecommit", "s3", "iam"]

_BRANCH = "main"
_SCRIPT_IN_GLUE = b"print('stored in glue')\n"
_SCRIPT_IN_REPO = b"print('committed to the repository')\n"


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-gluesc-").lower().replace("_", "-")[:63]
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})

    def drain_and_drop() -> None:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=name):
            doomed = [
                {"Key": v["Key"], "VersionId": v["VersionId"]}
                for v in page.get("Versions", []) + page.get("DeleteMarkers", [])
            ]
            if doomed:
                s3.delete_objects(Bucket=name, Delete={"Objects": doomed})
        s3.delete_bucket(Bucket=name)

    ctx.on_cleanup(_teardown(drain_and_drop, "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _job_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-gluesc-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "glue.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    return arn


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateJobFromSourceControl pulls the job definition committed to a CodeCommit branch folder:
    GetJob then reads the repository's description and the job's S3 script holds the committed script.
    """
    glue = ctx.client("glue")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    cc = ctx.client("codecommit")

    bucket = _bucket(ctx, s3)
    role_arn = _job_role(ctx, iam)
    job = ctx.unique_name("sim2real-gluesc-job-")
    script_key = f"scripts/{job}.py"
    script_location = f"s3://{bucket}/{script_key}"
    s3.put_object(Bucket=bucket, Key=script_key, Body=_SCRIPT_IN_GLUE)

    repo = ctx.unique_name("sim2real-gluesc-repo-")
    cc.create_repository(
        repositoryName=repo,
        repositoryDescription="sim2real job definitions",
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: cc.delete_repository(repositoryName=repo), "RepositoryDoesNotExistException"))

    committed = {
        "name": job,
        "description": "definition committed to the repository",
        "role": role_arn,
        "command": {"name": "glueetl", "scriptLocation": script_location, "pythonVersion": "3"},
    }
    commit = cc.create_commit(
        repositoryName=repo,
        branchName=_BRANCH,
        commitMessage="add job definition",
        putFiles=[
            {"filePath": f"{job}/{job}.json", "fileContent": json.dumps(committed, indent=2).encode()},
            {"filePath": f"{job}/{job}.py", "fileContent": _SCRIPT_IN_REPO},
        ],
    )
    commit_id = commit["commitId"]

    glue.create_job(
        Name=job,
        Description="definition stored in glue",
        Role=role_arn,
        Command={"Name": "glueetl", "ScriptLocation": script_location, "PythonVersion": "3"},
        GlueVersion="4.0",
        WorkerType="G.1X",
        NumberOfWorkers=2,
        SourceControlDetails={
            "Provider": "AWS_CODE_COMMIT",
            "Repository": repo,
            "Branch": _BRANCH,
            "Folder": job,
        },
        Tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_teardown(lambda: glue.delete_job(JobName=job), "EntityNotFoundException"))

    pulled = glue.update_job_from_source_control(
        JobName=job,
        Provider="AWS_CODE_COMMIT",
        RepositoryName=repo,
        BranchName=_BRANCH,
        Folder=job,
        CommitId=commit_id,
    )
    assert pulled["JobName"] == job, f"UpdateJobFromSourceControl answered JobName {pulled.get('JobName')!r}"

    stored = glue.get_job(JobName=job)["Job"]
    assert stored["Description"] == committed["description"], (
        f"after the pull GetJob reads Description {stored.get('Description')!r}"
    )
    assert stored["Command"]["ScriptLocation"] == script_location, (
        f"after the pull the script location is {stored['Command'].get('ScriptLocation')!r}"
    )
    script = s3.get_object(Bucket=bucket, Key=script_key)["Body"].read()
    assert script == _SCRIPT_IN_REPO, f"after the pull the job's S3 script holds {script!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
