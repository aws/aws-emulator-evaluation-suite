"""eb-version-delete-without-the-bundle-flag-keeps-the-s3-object."""
from __future__ import annotations

import io
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "eb-version-delete-without-the-bundle-flag-keeps-the-s3-object"
GROUP = "application-versions"
SERVICES = ["elasticbeanstalk", "s3"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the given not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bundle(marker: str) -> bytes:
    """A small zip whose single page carries ``marker``, so each bundle's bytes are distinct."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.html", f"<p>{marker}</p>\n")
    return buf.getvalue()


def _drop_bucket(s3, bucket: str) -> None:
    """Remove every object version and delete marker, then the bucket."""
    for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
        for entry in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=entry["Key"], VersionId=entry["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _drop_application(eb, app: str) -> None:
    """Delete the application and wait until it no longer lists, so its bucket outlives it."""
    eb.delete_application(ApplicationName=app, TerminateEnvByForce=True)
    deadline = time.monotonic() + 90
    while eb.describe_applications(ApplicationNames=[app])["Applications"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"application {app!r} still lists 90 s after its delete")
        time.sleep(2)


def _labels(eb, app: str) -> set[str]:
    pages = eb.get_paginator("describe_application_versions").paginate(ApplicationName=app)
    return {v["VersionLabel"] for page in pages for v in page["ApplicationVersions"]}


def _head_status(s3, bucket: str, key: str) -> int:
    try:
        return s3.head_object(Bucket=bucket, Key=key)["ResponseMetadata"]["HTTPStatusCode"]
    except ClientError as exc:
        return exc.response["ResponseMetadata"]["HTTPStatusCode"]


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """Deleting a version with DeleteSourceBundle omitted or false keeps its S3 bundle byte for byte,
    and a new version registers on it; only DeleteSourceBundle true removes the object.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/api/API_DeleteApplicationVersion.html
    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/applications-versions.html
    """
    eb = ctx.client("elasticbeanstalk")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-xsvc-ebkeep-").lower()
    location = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}
    }
    s3.create_bucket(Bucket=bucket, **location)
    ctx.on_cleanup(_teardown(lambda: _drop_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})

    bodies = {
        "omitted": _bundle(f"{bucket} omitted"),
        "false": _bundle(f"{bucket} false"),
        "true": _bundle(f"{bucket} true"),
    }
    keys = {case: f"bundles/{case}.zip" for case in bodies}
    for case, body in bodies.items():
        s3.put_object(Bucket=bucket, Key=keys[case], Body=body)

    app = ctx.unique_name("sim2real-xsvc-ebkeep-app-")
    eb.create_application(ApplicationName=app, Description="source bundle retention",
                          Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda: _drop_application(eb, app))

    for case in bodies:
        created = eb.create_application_version(
            ApplicationName=app, VersionLabel=f"v-{case}",
            SourceBundle={"S3Bucket": bucket, "S3Key": keys[case]}, Process=False,
        )["ApplicationVersion"]
        assert created["SourceBundle"] == {"S3Bucket": bucket, "S3Key": keys[case]}, (
            f"version v-{case} came back with SourceBundle {created.get('SourceBundle')!r}"
        )
    listed = _labels(eb, app)
    assert listed == {"v-omitted", "v-false", "v-true"}, f"the application lists {sorted(listed)!r}"

    eb.delete_application_version(ApplicationName=app, VersionLabel="v-omitted")
    eb.delete_application_version(ApplicationName=app, VersionLabel="v-false", DeleteSourceBundle=False)
    eb.delete_application_version(ApplicationName=app, VersionLabel="v-true", DeleteSourceBundle=True)

    listed = _labels(eb, app)
    assert listed == set(), f"versions still listed after all three deletes: {sorted(listed)!r}"

    # The retained bundles are read back from S3 itself, not from Elastic Beanstalk.
    for case in ("omitted", "false"):
        got = s3.get_object(Bucket=bucket, Key=keys[case])["Body"].read()
        assert got == bodies[case], (
            f"the {case} bundle changed in S3: {len(got)} bytes read, {len(bodies[case])} written"
        )
    status = _head_status(s3, bucket, keys["true"])
    assert status == 404, f"the bundle deleted with DeleteSourceBundle true answers HeadObject {status}"

    # A retained bundle stays usable: a new version registers on it and lists with its location.
    eb.create_application_version(
        ApplicationName=app, VersionLabel="v-reused",
        SourceBundle={"S3Bucket": bucket, "S3Key": keys["omitted"]}, Process=False,
    )
    ctx.on_cleanup(lambda: eb.delete_application_version(
        ApplicationName=app, VersionLabel="v-reused", DeleteSourceBundle=False))
    reread = eb.describe_application_versions(ApplicationName=app, VersionLabels=["v-reused"])
    found = [v["SourceBundle"] for v in reread["ApplicationVersions"]]
    assert found == [{"S3Bucket": bucket, "S3Key": keys["omitted"]}], (
        f"the version on the retained bundle reads back as {found!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
