"""secondary-artifact-without-artifact-identifier-rejected-on-create-and-update."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "secondary-artifact-without-artifact-identifier-rejected-on-create-and-update"
GROUP = "secondary-artifacts"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/standard:7.0"
_MARK = "codebuild-secondary-artifact-id"
_SPEC = "version: 0.2\nphases:\n  build:\n    commands:\n      - echo secondary\n"


def _refused(call):
    """``(code, message)`` the call is refused with; a success raises, quoting the response."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, the call succeeded: {answer!r}")


def _soft(undo, *codes):
    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _empty_bucket_then_delete(s3, bucket):
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        objs = [{"Key": o["Key"]} for o in page.get("Contents", [])]
        if objs:
            s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
    s3.delete_bucket(Bucket=bucket)


def _create_with_retry(cb, args):
    """CreateProject, backing off only while the fresh role's trust has not propagated."""
    nap = 2.0
    for attempt in range(10):
        try:
            return cb.create_project(**args)["project"]
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 9 or err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err.get("Message", ""):
                raise
            time.sleep(nap)
            nap = min(nap * 2, 10.0)
    raise AssertionError("unreachable")


def _secondary_ids(cb, name):
    project = cb.batch_get_projects(names=[name])["projects"][0]
    return [a.get("artifactIdentifier") for a in project.get("secondaryArtifacts", [])]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A secondary artifact must carry an artifactIdentifier: CreateProject and UpdateProject
    refuse one without it and change nothing, while the same artifact with an identifier is kept.

    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_ProjectArtifacts.html
    """
    cb = ctx.client("codebuild")
    iam = ctx.client("iam")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-cbsec-")
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(_soft(lambda: _empty_bucket_then_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": _MARK}]})

    role = ctx.unique_name("sim2real-cbsec-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": _MARK}])["Role"]["Arn"]
    ctx.on_cleanup(_soft(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    def secondary(identifier=None):
        art = {"type": "S3", "location": bucket, "name": "side-output", "namespaceType": "NONE",
               "packaging": "ZIP", "encryptionDisabled": True}
        if identifier is not None:
            art["artifactIdentifier"] = identifier
        return [art]

    def project_args(project_name, artifacts):
        return {
            "name": project_name,
            "source": {"type": "NO_SOURCE", "buildspec": _SPEC},
            "artifacts": {"type": "NO_ARTIFACTS"},
            "secondaryArtifacts": artifacts,
            "environment": {"type": "LINUX_CONTAINER", "image": _IMAGE,
                            "computeType": "BUILD_GENERAL1_SMALL"},
            "serviceRole": role_arn,
            "timeoutInMinutes": 5,
            "tags": [{"key": "sim2real", "value": _MARK}],
        }

    kept = ctx.unique_name("sim2real-cbsec-ok-")
    _create_with_retry(cb, project_args(kept, secondary("sideout")))
    ctx.on_cleanup(_soft(lambda: cb.delete_project(name=kept), "ResourceNotFoundException"))
    assert _secondary_ids(cb, kept) == ["sideout"], (
        f"the project with an identified secondary artifact reads {_secondary_ids(cb, kept)!r}")

    want = ("InvalidInputException", "Invalid input: artifactIdentifier is required for secondary artifacts")

    unnamed = ctx.unique_name("sim2real-cbsec-bad-")
    ctx.on_cleanup(_soft(lambda: cb.delete_project(name=unnamed), "ResourceNotFoundException"))
    got = _refused(lambda: cb.create_project(**project_args(unnamed, secondary())))
    assert got == want, f"CreateProject with an unidentified secondary artifact gave {got!r}, expected {want!r}"
    missing = cb.batch_get_projects(names=[unnamed])
    assert missing["projects"] == [] and missing["projectsNotFound"] == [unnamed], (
        f"the refused create left {len(missing['projects'])} project(s) behind")

    got = _refused(lambda: cb.update_project(name=kept, secondaryArtifacts=secondary()))
    assert got == want, f"UpdateProject with an unidentified secondary artifact gave {got!r}, expected {want!r}"
    assert _secondary_ids(cb, kept) == ["sideout"], (
        f"the refused update changed the secondary artifacts to {_secondary_ids(cb, kept)!r}")

    cb.update_project(name=kept, secondaryArtifacts=secondary("renamed"))
    assert _secondary_ids(cb, kept) == ["renamed"], (
        f"the identified update reads {_secondary_ids(cb, kept)!r}, expected ['renamed']")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
