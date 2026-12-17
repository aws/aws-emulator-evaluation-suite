"""secondary-source-versions-pin-each-secondary-by-its-source-identifier."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "secondary-source-versions-pin-each-secondary-by-its-source-identifier"
GROUP = "source-versions"
SERVICES = ["codebuild", "s3"]

_IMAGE = "aws/codebuild/amazonlinux-x86_64-standard:5.0"
_FINAL = {"SUCCEEDED", "FAILED", "FAULT", "TIMED_OUT", "STOPPED"}
_IDENT = "extras"
_SPEC = "\n".join([
    "version: 0.2",
    "env:",
    "  exported-variables:",
    "    - MAIN_MARK",
    "    - EXTRA_MARK",
    "phases:",
    "  build:",
    "    commands:",
    '      - export MAIN_MARK="$(cat main/mark.txt)"',
    f'      - export EXTRA_MARK="$(cat "$CODEBUILD_SRC_DIR_{_IDENT}/extra/mark.txt")"',
    '      - test -n "$MAIN_MARK" && test -n "$EXTRA_MARK"',
])


def _ignore_missing(undo, *missing: str):
    """A cleanup that tolerates only the given not-found codes and raises on anything else."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _zipped(path: str, text: str) -> bytes:
    raw = io.BytesIO()
    with zipfile.ZipFile(raw, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr(path, text)
    return raw.getvalue()


def _drop_versioned_bucket(s3, bucket: str) -> None:
    """Delete all versions and markers, then the bucket; NoSuchBucket means it is gone."""
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            entries = page.get("Versions", []) + page.get("DeleteMarkers", [])
            if entries:
                s3.delete_objects(Bucket=bucket, Delete={"Quiet": True, "Objects": [
                    {"Key": e["Key"], "VersionId": e["VersionId"]} for e in entries]})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


def _await_builds(ctx, cb, ids: list[str]) -> dict[str, dict]:
    """Poll BatchGetBuilds until every build is complete, within the check's remaining time."""
    left = ctx.time_left()
    cap = 720.0 if left is None else max(30.0, min(720.0, left - 90.0))
    deadline = time.monotonic() + cap
    while True:
        seen = {b["id"]: b for b in cb.batch_get_builds(ids=ids)["builds"]}
        open_ids = [i for i in ids if not seen.get(i, {}).get("buildComplete")]
        if not open_ids:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {cap:.0f}s these builds are incomplete: "
                f"{[seen.get(i, {}).get('currentPhase') for i in open_ids]!r}"
            )
        time.sleep(2)


def _stop_and_settle(cb, build_id: str) -> None:
    """Stop the build if it still runs, then wait for its terminal status."""
    if cb.batch_get_builds(ids=[build_id])["builds"][0]["buildStatus"] not in _FINAL:
        cb.stop_build(id=build_id)
    for _ in range(45):
        if cb.batch_get_builds(ids=[build_id])["builds"][0]["buildStatus"] in _FINAL:
            return
        time.sleep(2)
    raise AssertionError("a stopped build never became terminal during cleanup")


@tags("axis:happy-path", "cap:c3", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A project's secondarySourceVersions entry, keyed by sourceIdentifier, makes builds unpack
    that S3 object version of the secondary source; a build-level override for the identifier wins.

    Reference: https://docs.aws.amazon.com/codebuild/latest/APIReference/API_CreateProject.html
    Reference: https://docs.aws.amazon.com/codebuild/latest/userguide/sample-multi-in-out-create.html
    """
    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    cb = ctx.client("codebuild")

    bucket = ctx.unique_name("sim2real-xsvc-cbsec-").lower()
    # us-east-1 is the one Region whose CreateBucket refuses a LocationConstraint.
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=bucket)
    else:
        s3.create_bucket(Bucket=bucket,
                         CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drop_versioned_bucket(s3, bucket))
    s3.put_bucket_tagging(Bucket=bucket,
                          Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    main_mark = ctx.unique_name("main-")
    s3.put_object(Bucket=bucket, Key="main.zip", Body=_zipped("main/mark.txt", main_mark))
    first_mark = ctx.unique_name("extra-one-")
    second_mark = ctx.unique_name("extra-two-")
    first = s3.put_object(Bucket=bucket, Key="extra.zip",
                          Body=_zipped("extra/mark.txt", first_mark)).get("VersionId")
    second = s3.put_object(Bucket=bucket, Key="extra.zip",
                           Body=_zipped("extra/mark.txt", second_mark)).get("VersionId")
    assert all(isinstance(v, str) and v and v != "null" for v in (first, second)), (
        f"uploads to a versioned bucket returned VersionIds {first!r} and {second!r}"
    )
    assert first != second, "the two uploads of extra.zip share one VersionId"

    role = ctx.unique_name("sim2real-xsvc-cbsec-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "codebuild.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="read-both-zips", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:GetObjectVersion"],
             "Resource": f"arn:aws:s3:::{bucket}/*"},
            {"Effect": "Allow", "Action": ["s3:GetBucketAcl", "s3:GetBucketLocation"],
             "Resource": f"arn:aws:s3:::{bucket}"},
        ]}))
    ctx.on_cleanup(_ignore_missing(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="read-both-zips"),
        "NoSuchEntity"))

    project = ctx.unique_name("sim2real-xsvc-cbsec-")
    pin = [{"sourceIdentifier": _IDENT, "sourceVersion": first}]
    for attempt in range(10):
        try:
            cb.create_project(
                name=project,
                source={"type": "S3", "location": f"{bucket}/main.zip", "buildspec": _SPEC},
                secondarySources=[{"type": "S3", "location": f"{bucket}/extra.zip",
                                   "sourceIdentifier": _IDENT}],
                secondarySourceVersions=pin,
                artifacts={"type": "NO_ARTIFACTS"},
                environment={"type": "LINUX_CONTAINER", "image": _IMAGE,
                             "computeType": "BUILD_GENERAL1_SMALL", "privilegedMode": False},
                serviceRole=role_arn,
                timeoutInMinutes=5,
                logsConfig={"cloudWatchLogs": {"status": "DISABLED"},
                            "s3Logs": {"status": "DISABLED"}},
                tags=[{"key": "sim2real", "value": CHECK}],
            )
            break
        except ClientError as exc:
            # The new service role can take a few seconds before CodeBuild may assume it.
            if exc.response["Error"]["Code"] != "InvalidInputException" or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(_ignore_missing(lambda: cb.delete_project(name=project),
                                   "ResourceNotFoundException"))

    held = cb.batch_get_projects(names=[project])["projects"]
    assert [p.get("secondarySourceVersions") for p in held] == [pin], (
        f"the stored project's secondarySourceVersions are "
        f"{[p.get('secondarySourceVersions') for p in held]!r}, expected {pin!r}"
    )

    plain = cb.start_build(projectName=project)["build"]["id"]
    ctx.on_cleanup(lambda bid=plain: _stop_and_settle(cb, bid))
    newer = [{"sourceIdentifier": _IDENT, "sourceVersion": second}]
    overridden = cb.start_build(projectName=project,
                                secondarySourcesVersionOverride=newer)["build"]["id"]
    ctx.on_cleanup(lambda bid=overridden: _stop_and_settle(cb, bid))
    assert plain != overridden and all(
        b.startswith(f"{project}:") for b in (plain, overridden)
    ), f"StartBuild ids {plain!r} and {overridden!r} are not two distinct <project>:<id> values"

    builds = _await_builds(ctx, cb, [plain, overridden])
    marks = {}
    for label, bid in (("project-pinned", plain), ("overridden", overridden)):
        build = builds[bid]
        steps = [(p.get("phaseType"), p.get("phaseStatus")) for p in build.get("phases", [])]
        assert build["buildStatus"] == "SUCCEEDED", (
            f"the {label} build ended {build['buildStatus']!r}; phases {steps!r}"
        )
        marks[label] = {v["name"]: v.get("value")
                        for v in build.get("exportedEnvironmentVariables") or []}

    assert marks["project-pinned"] == {"MAIN_MARK": main_mark, "EXTRA_MARK": first_mark}, (
        f"the project-pinned build read {marks['project-pinned']!r}; expected the primary "
        f"{main_mark!r} and the pinned secondary {first_mark!r}, not the latest {second_mark!r}"
    )
    assert marks["overridden"] == {"MAIN_MARK": main_mark, "EXTRA_MARK": second_mark}, (
        f"the overridden build read {marks['overridden']!r}; expected {main_mark!r} and "
        f"the override's {second_mark!r}"
    )
    assert builds[plain].get("secondarySourceVersions") == pin, (
        f"the project-pinned build reports secondarySourceVersions "
        f"{builds[plain].get('secondarySourceVersions')!r}, expected {pin!r}"
    )
    assert builds[overridden].get("secondarySourceVersions") == newer, (
        f"the overridden build reports secondarySourceVersions "
        f"{builds[overridden].get('secondarySourceVersions')!r}, expected {newer!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
