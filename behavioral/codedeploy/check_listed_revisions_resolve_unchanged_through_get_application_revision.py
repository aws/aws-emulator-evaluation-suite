"""listed-revisions-resolve-unchanged-through-get-application-revision."""
from __future__ import annotations

import datetime
import hashlib

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "listed-revisions-resolve-unchanged-through-get-application-revision"
GROUP = "relation"
SERVICES = ["codedeploy", "s3"]

_TAG = {"Key": "sim2real", "Value": CHECK}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _appspec(alias: str) -> str:
    """A Lambda AppSpec shifting ``alias`` of a function the check names."""
    return (
        "version: 0.0\n"
        "Resources:\n"
        "  - target:\n"
        "      Type: AWS::Lambda::Function\n"
        "      Properties:\n"
        "        Name: sim2real-revision-fn\n"
        f"        Alias: {alias}\n"
        "        CurrentVersion: '1'\n"
        "        TargetVersion: '2'\n"
    )


def _empty_versioned_bucket(s3, bucket: str) -> None:
    pages = s3.get_paginator("list_object_versions").paginate(Bucket=bucket)
    for page in pages:
        for v in page.get("Versions", []) + page.get("DeleteMarkers", []):
            s3.delete_object(Bucket=bucket, Key=v["Key"], VersionId=v["VersionId"])
    s3.delete_bucket(Bucket=bucket)


def _all_revisions(cd, app: str) -> list[dict]:
    pages = cd.get_paginator("list_application_revisions").paginate(applicationName=app)
    return [r for page in pages for r in page["revisions"]]


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Each revision ListApplicationRevisions returns, passed back unchanged, resolves through
    GetApplicationRevision: an S3 bundle pinned by version and ETag to itself, and inline AppSpec
    content, listed by its sha256 alone, to the full content registered.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/userguide/application-revisions-view-details.html
    """
    cd = ctx.client("codedeploy")
    s3 = ctx.client("s3")
    started = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=5)

    bucket = ctx.unique_name("sim2real-cdrev-").lower()
    params = {"Bucket": bucket}
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(_teardown(lambda: _empty_versioned_bucket(s3, bucket), "NoSuchBucket"))
    s3.put_bucket_tagging(Bucket=bucket, Tagging={"TagSet": [_TAG]})
    s3.put_bucket_versioning(Bucket=bucket, VersioningConfiguration={"Status": "Enabled"})

    key = "bundles/appspec.yaml"
    put = s3.put_object(Bucket=bucket, Key=key, Body=_appspec("from-s3").encode())
    version_id = put["VersionId"]
    etag = put["ETag"].strip('"')

    app = ctx.unique_name("sim2real-cdrev-app-")
    cd.create_application(applicationName=app, computePlatform="Lambda", tags=[_TAG])
    ctx.on_cleanup(
        _teardown(lambda: cd.delete_application(applicationName=app),
                  "ApplicationDoesNotExistException")
    )

    s3_revision = {
        "revisionType": "S3",
        "s3Location": {
            "bucket": bucket, "key": key, "bundleType": "YAML",
            "version": version_id, "eTag": etag,
        },
    }
    content = _appspec("inline")
    inline_revision = {
        "revisionType": "AppSpecContent",
        "appSpecContent": {"content": content,
                           "sha256": hashlib.sha256(content.encode()).hexdigest()},
    }
    cd.register_application_revision(
        applicationName=app, revision=s3_revision, description="bundle in s3"
    )
    cd.register_application_revision(
        applicationName=app, revision=inline_revision, description="inline appspec"
    )

    listed = _all_revisions(cd, app)
    types = sorted(r["revisionType"] for r in listed)
    assert types == ["AppSpecContent", "S3"], (
        f"expected one S3 and one AppSpecContent revision listed, got types {types!r}: {listed!r}"
    )
    by_type = {r["revisionType"]: r for r in listed}
    assert by_type["S3"] == s3_revision, (
        f"listed S3 revision {by_type['S3']!r} differs from the registered {s3_revision!r}"
    )
    listed_inline = {
        "revisionType": "AppSpecContent",
        "appSpecContent": {"sha256": inline_revision["appSpecContent"]["sha256"]},
    }
    assert by_type["AppSpecContent"] == listed_inline, (
        f"listed inline revision {by_type['AppSpecContent']!r}, expected it named by its "
        f"sha256 alone: {listed_inline!r}"
    )

    descriptions = {"S3": "bundle in s3", "AppSpecContent": "inline appspec"}
    registered = {"S3": s3_revision, "AppSpecContent": inline_revision}
    for rtype, item in by_type.items():
        got = cd.get_application_revision(applicationName=app, revision=item)
        assert got["applicationName"] == app, (
            f"GetApplicationRevision for the {rtype} item named application "
            f"{got['applicationName']!r}, expected {app!r}"
        )
        assert got["revision"] == registered[rtype], (
            f"GetApplicationRevision returned {got['revision']!r} for the listed {rtype} item "
            f"{item!r}, expected the registered {registered[rtype]!r}"
        )
        info = got["revisionInfo"]
        assert info.get("description") == descriptions[rtype], (
            f"{rtype} revision description read back as {info.get('description')!r}, "
            f"expected {descriptions[rtype]!r}"
        )
        registered_at = info.get("registerTime")
        assert isinstance(registered_at, datetime.datetime), (
            f"{rtype} revisionInfo registerTime is {type(registered_at).__name__}, "
            "expected a timestamp"
        )
        assert registered_at >= started, (
            f"{rtype} revision registerTime {registered_at.isoformat()} is earlier than "
            f"{started.isoformat()}, five minutes before the check started"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
