"""describe-application-versions-pages-partition-the-applications-versions."""
from __future__ import annotations

import io
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "describe-application-versions-pages-partition-the-applications-versions"
GROUP = "pagination"
SERVICES = ["elasticbeanstalk"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
_COUNT = 5
_PAGE = 2


def _labels_unpaged(eb, app):
    resp = eb.describe_application_versions(ApplicationName=app)
    return [v["VersionLabel"] for v in resp["ApplicationVersions"]], resp.get("NextToken")


def _bundle_bucket(ctx, s3):
    """The check's own bucket holding one small zip bundle; emptied and deleted at the end."""
    bucket = ctx.unique_name("sim2real-ebver-pg-")[:63].lower()
    cfg = {} if ctx.region == "us-east-1" else {
        "CreateBucketConfiguration": {"LocationConstraint": ctx.region}}
    s3.create_bucket(Bucket=bucket, **cfg)

    def _empty_and_delete():
        try:
            for obj in s3.list_objects_v2(Bucket=bucket).get("Contents", []):
                s3.delete_object(Bucket=bucket, Key=obj["Key"])
            s3.delete_bucket(Bucket=bucket)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchBucket":
                raise

    ctx.on_cleanup(_empty_and_delete)
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": _TAG})
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("index.html", "<p>paged versions</p>\n")
    s3.put_object(Bucket=bucket, Key="bundle.zip", Body=buf.getvalue())
    return {"S3Bucket": bucket, "S3Key": "bundle.zip"}


def _drop_app(eb, app, budget_s=120.0):
    """Delete the application with its versions, then wait until it is no longer listed."""
    if eb.describe_applications(ApplicationNames=[app])["Applications"]:
        eb.delete_application(ApplicationName=app, TerminateEnvByForce=True)
    deadline = time.monotonic() + budget_s
    while eb.describe_applications(ApplicationNames=[app])["Applications"]:
        if time.monotonic() > deadline:
            raise AssertionError(f"application still listed {budget_s}s after DeleteApplication")
        time.sleep(2)


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Paging an application's five versions with MaxRecords=2 returns pages of 2, 2 and 1 whose
    labels are exactly the versions created, none twice; with no MaxRecords all arrive in one page.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/api/API_DescribeApplicationVersions.html
    """
    eb = ctx.client("elasticbeanstalk")
    bundle = _bundle_bucket(ctx, ctx.client("s3"))
    app = ctx.unique_name("sim2real-ebver-pg-")
    eb.create_application(ApplicationName=app, Description="paged versions", Tags=_TAG)
    ctx.on_cleanup(lambda: _drop_app(eb, app))

    labels = [f"r{i}-{ctx.unique_name('v')[-6:]}" for i in range(_COUNT)]
    for label in labels:
        eb.create_application_version(
            ApplicationName=app, VersionLabel=label, Description=f"release {label}",
            SourceBundle=bundle, Process=False, Tags=_TAG,
        )

        def _undo(lbl=label):
            try:
                eb.delete_application_version(
                    ApplicationName=app, VersionLabel=lbl, DeleteSourceBundle=False
                )
            except ClientError as exc:
                err = exc.response["Error"]
                if err["Code"] != "InvalidParameterValue" or "does not exist" not in err["Message"]:
                    raise

        ctx.on_cleanup(_undo)

    deadline = time.monotonic() + 60
    unpaged, token = _labels_unpaged(eb, app)
    while sorted(unpaged) != sorted(labels) and time.monotonic() < deadline:
        time.sleep(2)
        unpaged, token = _labels_unpaged(eb, app)
    assert sorted(unpaged) == sorted(labels), (
        f"with no MaxRecords the listing held {len(unpaged)} of the {_COUNT} versions created"
    )
    assert token is None, "with no MaxRecords the single response still carried a NextToken"

    pages, token = [], None
    for _ in range(_COUNT + 2):
        req = {"ApplicationName": app, "MaxRecords": _PAGE, **({"NextToken": token} if token else {})}
        resp = eb.describe_application_versions(**req)
        pages.append([v["VersionLabel"] for v in resp["ApplicationVersions"]])
        token = resp.get("NextToken")
        if not token:
            break
    assert token is None, f"paging had not ended after {len(pages)} pages"
    sizes = [len(p) for p in pages]
    assert sizes == [2, 2, 1], f"MaxRecords={_PAGE} over {_COUNT} versions gave page sizes {sizes!r}"
    joined = [lbl for p in pages for lbl in p]
    assert len(set(joined)) == len(joined), f"a version appeared on two pages: {pages!r}"
    assert sorted(joined) == sorted(labels), (
        f"paged labels {sorted(joined)!r} differ from the versions created {sorted(labels)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
