"""create-project-s3-artifacts-without-location-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-project-s3-artifacts-without-location-rejected"
GROUP = "artifacts"
SERVICES = ["codebuild"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_SPEC = json.dumps({"version": 0.2, "phases": {"build": {"commands": ["echo ready"]}}})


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


def _service_role(ctx, iam) -> str:
    role = ctx.unique_name("sim2real-cbloc-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }]}
    arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    return arn


def _request(name: str, role_arn: str, artifacts: dict) -> dict:
    return {
        "name": name,
        "source": {"type": "NO_SOURCE", "buildspec": _SPEC},
        "artifacts": artifacts,
        "environment": {"type": "LINUX_CONTAINER", "image": _IMAGE,
                        "computeType": "BUILD_GENERAL1_SMALL", "privilegedMode": False},
        "serviceRole": role_arn,
        "tags": [{"key": "sim2real", "value": CHECK}],
    }


def _create_when_assumable(cb, request: dict) -> dict:
    """CreateProject, retried with backoff while CodeBuild cannot yet assume the new role."""
    for attempt in range(9):
        try:
            return cb.create_project(**request)["project"]
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "InvalidInputException" or "sts:AssumeRole" not in err["Message"]:
                raise
            time.sleep(min(2.0 * 1.6 ** attempt, 20.0))
    raise AssertionError("CodeBuild never accepted the new service role")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateProject refuses S3 artifacts that name no output bucket and stores no project,
    while the same request naming the check's own bucket is accepted.
    """
    cb = ctx.client("codebuild")
    s3 = ctx.client("s3")
    iam = ctx.client("iam")

    bucket = ctx.unique_name("sim2real-cbloc-")
    kwargs = {}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(Bucket=bucket, **kwargs)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    role_arn = _service_role(ctx, iam)

    control = ctx.unique_name("sim2real-cbloc-ok-")
    made = _create_when_assumable(
        cb, _request(control, role_arn, {"type": "S3", "location": bucket, "name": "out"}))
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=control),
                             "ResourceNotFoundException"))
    assert (made["artifacts"]["type"], made["artifacts"].get("location")) == ("S3", bucket), (
        f"control project stored artifacts {made['artifacts']!r}")

    refused = ctx.unique_name("sim2real-cbloc-bad-")
    code, message = _refused(lambda: cb.create_project(
        **_request(refused, role_arn, {"type": "S3", "name": "out"})))
    # A wrongly accepted project would otherwise outlive the check.
    ctx.on_cleanup(_teardown(lambda: cb.delete_project(name=refused),
                             "ResourceNotFoundException"))
    assert (code, message) == ("InvalidInputException", "Invalid artifacts: location is required"), (
        f"S3 artifacts without a location were refused with {code!r}: {message!r}")

    seen = cb.batch_get_projects(names=[control, refused])
    assert [p["name"] for p in seen["projects"]] == [control], (
        f"BatchGetProjects found {len(seen['projects'])} project(s); expected only the control")
    assert seen.get("projectsNotFound") == [refused], (
        f"the refused project is not reported missing: {seen.get('projectsNotFound')!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
