"""delete-application-keeps-source-bundle-in-storage-location-bucket."""
from __future__ import annotations

import io
import time
import zipfile

from behavioral_harness import tags

CHECK = "delete-application-keeps-source-bundle-in-storage-location-bucket"
GROUP = "storage-bucket"
SERVICES = ["elasticbeanstalk", "s3"]


def _bundle(marker: str) -> bytes:
    """A small zip source bundle whose only file carries ``marker``."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("index.html", f"<html><body>{marker}</body></html>\n")
    return buf.getvalue()


def _app_present(eb, name: str) -> bool:
    return bool(eb.describe_applications(ApplicationNames=[name])["Applications"])


def _drop_app(eb, name: str) -> None:
    """Delete the application when a read still shows it."""
    if _app_present(eb, name):
        eb.delete_application(ApplicationName=name, TerminateEnvByForce=True)


def _until(probe, done, *, budget_s: float, what: str):
    deadline = time.monotonic() + budget_s
    while True:
        value = probe()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not happen within {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:api", "plane:control", "plane:data")
def run(ctx) -> None:
    """DeleteApplication removes the application and its versions from Elastic Beanstalk but
    leaves a version's source bundle in the Elastic Beanstalk storage bucket intact and readable.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/api/API_DeleteApplication.html
    """
    eb = ctx.client("elasticbeanstalk")
    s3 = ctx.client("s3")
    app = ctx.unique_name("sim2real-xsvc-ebapp-")
    label = "v1"
    key = f"{app}/bundle.zip"
    body = _bundle(app)

    bucket = eb.create_storage_location()["S3Bucket"]
    wanted = f"elasticbeanstalk-{ctx.region}-{ctx.account}"
    assert bucket == wanted, f"CreateStorageLocation named {bucket!r}, expected {wanted!r}"
    s3.put_object(Bucket=bucket, Key=key, Body=body)
    ctx.on_cleanup(lambda k=key: s3.delete_object(Bucket=bucket, Key=k))

    eb.create_application(ApplicationName=app, Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(lambda n=app: _drop_app(eb, n))
    version = eb.create_application_version(
        ApplicationName=app, VersionLabel=label, Process=False,
        SourceBundle={"S3Bucket": bucket, "S3Key": key},
    )["ApplicationVersion"]
    assert version["SourceBundle"] == {"S3Bucket": bucket, "S3Key": key}, (
        f"the version recorded SourceBundle {version['SourceBundle']!r}"
    )
    listed = eb.describe_application_versions(ApplicationName=app)["ApplicationVersions"]
    assert [v["VersionLabel"] for v in listed] == [label], (
        f"before the delete the application lists versions {[v['VersionLabel'] for v in listed]!r}"
    )

    eb.delete_application(ApplicationName=app)
    _until(lambda: _app_present(eb, app), lambda present: not present,
           budget_s=120, what="the application disappearing from DescribeApplications")
    left = eb.describe_application_versions(ApplicationName=app)["ApplicationVersions"]
    assert left == [], f"after the delete {len(left)} version(s) of the application still list"

    head = s3.head_object(Bucket=bucket, Key=key)
    assert head["ContentLength"] == len(body), (
        f"the source bundle now has ContentLength {head['ContentLength']!r}, expected {len(body)}"
    )
    got = s3.get_object(Bucket=bucket, Key=key)["Body"].read()
    assert got == body, f"the source bundle reads back {len(got)} bytes that differ from the upload"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
