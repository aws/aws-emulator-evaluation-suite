"""update-project-badge-on-s3-source-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-project-badge-on-s3-source-rejected"
GROUP = "source-providers"
SERVICES = ["codebuild", "s3"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_KEY = "source/bundle.zip"


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_role(iam, role_name):
    for policy in iam.list_role_policies(RoleName=role_name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role_name, PolicyName=policy)
    iam.delete_role(RoleName=role_name)


def _empty_and_delete(s3, bucket):
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for item in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=item["Key"], VersionId=item["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _bundle():
    """A zip holding only a buildspec of shell built-ins."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(
            "buildspec.yml",
            "version: 0.2\nphases:\n  build:\n    commands:\n      - echo from-s3\n",
        )
    return buf.getvalue()


def _until_role_accepted(call, what, retry_code="InvalidInputException"):
    """CodeBuild refuses a role it cannot yet assume; retry that one refusal, at most 10 attempts."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != retry_code or attempt == 9:
                raise AssertionError(f"{what} kept failing: {exc.response['Error']!r}") from exc
            time.sleep(min(2.0 * 1.5**attempt, 10.0))


def _refusal(fn):
    """``(code, message)`` of a refused call; a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but succeeded: {result!r}")


def _read(cb, name):
    found = cb.batch_get_projects(names=[name])["projects"]
    assert len(found) == 1, f"BatchGetProjects for {name!r} returned {len(found)} projects"
    return found[0]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Build badges do not apply to an S3 source: UpdateProject enabling the badge on a project whose
    source is a zip in S3 is refused and the project keeps its badge off, while an update of its
    description that leaves the badge off is accepted.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/sample-build-badges.html
    """
    cb = ctx.client("codebuild")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-xsvc-cbsrc-").lower()
    create = {"Bucket": bucket}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        create["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**create)
    ctx.on_cleanup(_teardown(lambda: _empty_and_delete(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_object(Bucket=bucket, Key=_KEY, Body=_bundle())

    role_name = ctx.unique_name("sim2real-xsvc-cbsrc-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]}
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="source-and-logs",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
             "Resource": f"arn:aws:s3:::{bucket}/{_KEY}"},
            {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
             "Resource": f"arn:aws:logs:{ctx.region}:{ctx.account}:log-group:/aws/codebuild/sim2real-*"},
        ]}),
    )

    name = ctx.unique_name("sim2real-xsvc-cbsrc-")
    _until_role_accepted(
        lambda: cb.create_project(
            name=name,
            description="s3 source",
            source={"type": "S3", "location": f"{bucket}/{_KEY}"},
            artifacts={"type": "NO_ARTIFACTS"},
            environment={
                "type": "LINUX_CONTAINER",
                "image": _IMAGE,
                "computeType": "BUILD_GENERAL1_SMALL",
                "privilegedMode": False,
            },
            serviceRole=role_arn,
            tags=[{"key": "sim2real", "value": CHECK}],
        ),
        "CreateProject with an S3 source",
    )
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=name), "ResourceNotFoundException"))
    project = _read(cb, name)
    assert project["source"]["type"] == "S3", project["source"]
    assert project["source"]["location"] == f"{bucket}/{_KEY}", project["source"]
    assert project["badge"]["badgeEnabled"] is False, project["badge"]

    got = _refusal(lambda: cb.update_project(name=name, badgeEnabled=True))
    assert got == ("InvalidInputException", "Build badges are not supported for S3 source"), got

    after = _read(cb, name)
    assert after["badge"]["badgeEnabled"] is False, (
        f"a refused badge update left the badge {after['badge']!r}"
    )
    assert "badgeRequestUrl" not in after["badge"], after["badge"]

    kept = cb.update_project(name=name, description="still s3", badgeEnabled=False)["project"]
    assert kept["description"] == "still s3", kept.get("description")
    assert kept["badge"]["badgeEnabled"] is False, kept["badge"]
    assert _read(cb, name)["description"] == "still s3", _read(cb, name).get("description")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
