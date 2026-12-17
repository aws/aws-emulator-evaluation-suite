"""secondary-source-without-source-identifier-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "secondary-source-without-source-identifier-rejected"
GROUP = "source-identifiers"
SERVICES = ["codebuild", "s3"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_STOPPED = {"SUCCEEDED", "FAILED", "FAULT", "TIMED_OUT", "STOPPED"}
_ALIAS = "sidecar"
_SPEC = "\n".join([
    "version: 0.2",
    "env:",
    "  exported-variables:",
    "    - SIDECAR_TEXT",
    "phases:",
    "  build:",
    "    commands:",
    f'      - export SIDECAR_TEXT="$(cat "$CODEBUILD_SRC_DIR_{_ALIAS}/note.txt")"',
    '      - test -n "$SIDECAR_TEXT"',
])


def _tolerate(undo, *missing: str):
    """Run ``undo``; the listed not-found codes mean done, every other error propagates."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises with what came back."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was expected to be refused but returned {answer!r}")


def _one_file_zip(name: str, text: str) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(name, text)
    return out.getvalue()


def _remove_bucket(s3, bucket: str) -> None:
    """Delete every object, then the bucket; NoSuchBucket counts as already removed."""
    try:
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys, "Quiet": True})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _end_build(cb, build_id: str) -> None:
    """Stop a still-running build and wait for it to finish."""
    if cb.batch_get_builds(ids=[build_id])["builds"][0]["buildStatus"] not in _STOPPED:
        cb.stop_build(id=build_id)
    for _ in range(45):
        if cb.batch_get_builds(ids=[build_id])["builds"][0]["buildStatus"] in _STOPPED:
            return
        time.sleep(2)
    raise AssertionError("the build did not finish while cleanup waited")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:data-plane", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """CreateProject refuses a secondary source that has no sourceIdentifier, while the primary
    needs none; with the identifier added, the build unpacks it under CODEBUILD_SRC_DIR_<id>.

    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/create-project.html
    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/sample-multi-in-out-create.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    cb = ctx.client("codebuild")

    bucket = ctx.unique_name("sim2real-xsvc-cbsid-").lower()
    # us-east-1 is the one Region whose CreateBucket refuses a LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _remove_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    note = ctx.unique_name("note-")
    s3.put_object(Bucket=bucket, Key="primary.zip", Body=_one_file_zip("readme.txt", "primary"))
    s3.put_object(Bucket=bucket, Key="sidecar.zip", Body=_one_file_zip("note.txt", note))

    role = ctx.unique_name("sim2real-xsvc-cbsid-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_tolerate(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-zips", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["s3:GetBucketAcl", "s3:GetBucketLocation"],
             "Resource": f"arn:aws:s3:::{bucket}"},
        ]}))
    ctx.on_cleanup(_tolerate(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-zips"), "NoSuchEntity"))

    def request(name: str, secondary: dict) -> dict:
        return {
            "name": name,
            "source": {"type": "S3", "location": f"{bucket}/primary.zip", "buildspec": _SPEC},
            "secondarySources": [secondary],
            "artifacts": {"type": "NO_ARTIFACTS"},
            "environment": {"type": "LINUX_CONTAINER", "image": _IMAGE,
                            "computeType": "BUILD_GENERAL1_SMALL", "privilegedMode": False},
            "serviceRole": role_arn,
            "timeoutInMinutes": 5,
            "logsConfig": {"cloudWatchLogs": {"status": "DISABLED"},
                           "s3Logs": {"status": "DISABLED"}},
            "tags": [{"key": "sim2real", "value": CHECK}],
        }

    unnamed = {"type": "S3", "location": f"{bucket}/sidecar.zip"}
    named = dict(unnamed, sourceIdentifier=_ALIAS)

    control = ctx.unique_name("sim2real-xsvc-cbsid-ok-")
    for attempt in range(10):
        try:
            cb.create_project(**request(control, named))
            break
        except ClientError as exc:
            # CodeBuild may refuse a just-created role until it can assume it.
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_tolerate(lambda: cb.delete_project(name=control),
                             "ResourceNotFoundException"))

    refused = ctx.unique_name("sim2real-xsvc-cbsid-no-")

    def unnamed_create() -> dict:
        made = cb.create_project(**request(refused, unnamed))
        ctx.on_cleanup(_tolerate(lambda: cb.delete_project(name=refused),
                                 "ResourceNotFoundException"))
        return made

    code, message = _refusal(unnamed_create)
    assert (code, message) == (
        "InvalidInputException", "Invalid input: sourceIdentifier is required for secondary sources",
    ), f"CreateProject with an unnamed secondary source answered {code!r}: {message!r}"
    lookup = cb.batch_get_projects(names=[refused])
    assert (lookup["projects"], lookup["projectsNotFound"]) == ([], [refused]), (
        f"after the refusal BatchGetProjects answered projects "
        f"{[p.get('name') for p in lookup['projects']]!r}, notFound {lookup['projectsNotFound']!r}"
    )

    kept = cb.batch_get_projects(names=[control])["projects"]
    assert len(kept) == 1, f"BatchGetProjects found {len(kept)} control projects, expected 1"
    stored = kept[0]
    assert "sourceIdentifier" not in stored["source"], (
        f"the primary source was stored with sourceIdentifier "
        f"{stored['source'].get('sourceIdentifier')!r} though none was sent"
    )
    idents = [s.get("sourceIdentifier") for s in stored.get("secondarySources", [])]
    assert idents == [_ALIAS], f"the stored secondary identifiers are {idents!r}"

    build_id = cb.start_build(projectName=control)["build"]["id"]
    ctx.on_cleanup(lambda bid=build_id: _end_build(cb, bid))
    left = ctx.time_left()
    cap = 600.0 if left is None else max(30.0, min(600.0, left - 90.0))
    deadline = time.monotonic() + cap
    while True:
        build = cb.batch_get_builds(ids=[build_id])["builds"][0]
        if build.get("buildComplete"):
            break
        assert time.monotonic() < deadline, (
            f"the control build is still {build.get('currentPhase')!r} after {cap:.0f}s"
        )
        time.sleep(2)
    steps = [(p.get("phaseType"), p.get("phaseStatus")) for p in build.get("phases", [])]
    assert build["buildStatus"] == "SUCCEEDED", (
        f"the control build ended {build['buildStatus']!r}; phases {steps!r}"
    )
    exported = {v["name"]: v.get("value") for v in build.get("exportedEnvironmentVariables") or []}
    assert exported == {"SIDECAR_TEXT": note}, (
        f"the build exported {exported!r}; expected the secondary note {note!r} read from "
        f"CODEBUILD_SRC_DIR_{_ALIAS}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
