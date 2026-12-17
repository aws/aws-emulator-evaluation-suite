"""update-project-to-s3-artifacts-without-location-rejected-and-keeps-no-artifacts."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-project-to-s3-artifacts-without-location-rejected-and-keeps-no-artifacts"
GROUP = "artifacts"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; ``not_found`` codes mean gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` fails with; a success raises, naming what came back."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _stored_artifacts(cb, name: str) -> dict:
    return cb.batch_get_projects(names=[name])["projects"][0]["artifacts"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateProject refuses switching a project to S3 artifacts with no output bucket and leaves
    its NO_ARTIFACTS setting in place; the same switch naming a bucket then takes effect.
    """
    cb = ctx.client("codebuild")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-cbupd-")
    kwargs = {}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kwargs)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    role = ctx.unique_name("sim2real-cbupd-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    project = ctx.unique_name("sim2real-cbupd-prj-")
    spec = json.dumps({"version": 0.2, "phases": {"build": {"commands": ["echo staged"]}}})
    for attempt in range(9):
        try:
            cb.create_project(
                name=project,
                source={"type": "NO_SOURCE", "buildspec": spec},
                artifacts={"type": "NO_ARTIFACTS"},
                environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                             "computeType": "BUILD_GENERAL1_SMALL", "privilegedMode": False},
                serviceRole=role_arn,
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A new role is not assumable by CodeBuild until IAM propagates it.
            if err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err["Message"]:
                raise
            time.sleep(min(2.0 * 1.6 ** attempt, 20.0))
    else:
        raise AssertionError("CodeBuild never accepted the new service role")
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=project),
                             "ResourceNotFoundException"))
    before = _stored_artifacts(cb, project)
    assert before["type"] == "NO_ARTIFACTS", f"new project stored artifacts {before!r}"

    code, message = _refused(lambda: cb.update_project(
        name=project, artifacts={"type": "S3", "name": "out"}))
    assert (code, message) == ("InvalidInputException", "Invalid artifacts: location is required"), (
        f"switching to S3 artifacts without a location was refused with {code!r}: {message!r}")
    kept = _stored_artifacts(cb, project)
    assert kept == before, f"the refused update changed the stored artifacts to {kept!r}"

    updated = cb.update_project(
        name=project, artifacts={"type": "S3", "location": bucket, "name": "out"})["project"]
    assert (updated["artifacts"]["type"], updated["artifacts"].get("location")) == ("S3", bucket), (
        f"the update naming a bucket returned artifacts {updated['artifacts']!r}")
    after = _stored_artifacts(cb, project)
    assert (after["type"], after.get("location"), after.get("name")) == ("S3", bucket, "out"), (
        f"after the accepted update the project stores artifacts {after!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
