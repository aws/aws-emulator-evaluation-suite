"""list-application-revisions-bucket-and-key-prefix-filters-narrow-to-matching-bundles."""
from __future__ import annotations

import hashlib
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-application-revisions-bucket-and-key-prefix-filters-narrow-to-matching-bundles"
GROUP = "filtering"
SERVICES = ["codedeploy"]

_TAG = {"Key": "sim2real", "Value": CHECK}
_KEYS = ("releases/red.yaml", "releases/green.yaml", "drafts/blue.yaml",
         "archive/releases/old.yaml")
# A key in a second bucket that the first bucket also holds, so only the bucket tells them apart.
_ELSEWHERE = "releases/red.yaml"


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


def _spec(alias: str) -> str:
    return (
        "version: 0.0\n"
        "Resources:\n"
        "  - routed:\n"
        "      Type: AWS::Lambda::Function\n"
        "      Properties:\n"
        "        Name: sim2real-filter-target\n"
        f"        Alias: {alias}\n"
        "        CurrentVersion: '1'\n"
        "        TargetVersion: '2'\n"
    )


def _drop_bucket(s3, bucket: str) -> None:
    for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
        for obj in page.get("Contents", []):
            s3.delete_object(Bucket=bucket, Key=obj["Key"])
    s3.delete_bucket(Bucket=bucket)


def _listed(cd, app: str, **filters) -> list[tuple]:
    """Every revision the filtered listing names, as (type, bucket, key) or (type, sha256)."""
    out: list[tuple] = []
    for page in cd.get_paginator("list_application_revisions").paginate(
        applicationName=app, **filters
    ):
        for rev in page["revisions"]:
            if rev["revisionType"] == "S3":
                loc = rev["s3Location"]
                out.append(("S3", loc["bucket"], loc["key"]))
            else:
                out.append((rev["revisionType"], rev["appSpecContent"]["sha256"]))
    return out


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListApplicationRevisions with s3Bucket lists only the S3 revisions in that bucket, and adding
    s3KeyPrefix narrows them to keys that start with the prefix, not keys merely containing it;
    inline AppSpec content and the same key in another bucket are in neither.

    Reference: https://docs.aws.amazon.com/codedeploy/latest/userguide/application-revisions-view-details.html
    """
    cd = ctx.client("codedeploy")
    s3 = ctx.client("s3")

    bucket = ctx.unique_name("sim2real-cdfilter-").lower()
    other = ctx.unique_name("sim2real-cdfilter-alt-").lower()
    for name in (bucket, other):
        params = {"Bucket": name}
        if ctx.region != "us-east-1":
            params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
        s3.create_bucket(**params)
        ctx.on_cleanup(_teardown(lambda name=name: _drop_bucket(s3, name), "NoSuchBucket"))
        s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [_TAG]})

    app = ctx.unique_name("sim2real-cdfilter-app-")
    cd.create_application(applicationName=app, computePlatform="Lambda", tags=[_TAG])
    ctx.on_cleanup(
        _teardown(lambda: cd.delete_application(applicationName=app),
                  "ApplicationDoesNotExistException")
    )

    bundles = [(bucket, k) for k in _KEYS] + [(other, _ELSEWHERE)]
    for where, key in bundles:
        s3.put_object(Bucket=where, Key=key, Body=_spec(key.rsplit("/", 1)[1][:-5]).encode())
        cd.register_application_revision(
            applicationName=app,
            revision={"revisionType": "S3",
                      "s3Location": {"bucket": where, "key": key, "bundleType": "YAML"}},
        )
    inline = _spec("inline")
    digest = hashlib.sha256(inline.encode()).hexdigest()
    cd.register_application_revision(
        applicationName=app,
        revision={"revisionType": "AppSpecContent",
                  "appSpecContent": {"content": inline, "sha256": digest}},
    )

    everything = {("S3", b, k) for b, k in bundles} | {("AppSpecContent", digest)}
    # The listing may trail the registrations; wait until the unfiltered listing holds them all.
    deadline = time.monotonic() + 60
    while True:
        unfiltered = _listed(cd, app)
        if set(unfiltered) == everything:
            break
        assert time.monotonic() < deadline, (
            f"after 60 s the unfiltered listing is {sorted(unfiltered)!r}, "
            f"expected {sorted(everything)!r}"
        )
        time.sleep(2)
    assert len(unfiltered) == len(everything), (
        f"the unfiltered listing names a revision twice: {sorted(unfiltered)!r}"
    )

    by_bucket = _listed(cd, app, s3Bucket=bucket)
    assert sorted(by_bucket) == sorted(("S3", bucket, k) for k in _KEYS), (
        f"filtering by the bucket listed {sorted(by_bucket)!r}, expected exactly its own "
        f"S3 bundles {sorted(_KEYS)!r}, no other bucket's and no inline revision"
    )

    released = _listed(cd, app, s3Bucket=bucket, s3KeyPrefix="releases/")
    assert sorted(released) == sorted(("S3", bucket, k) for k in _KEYS[:2]), (
        f"filtering by bucket and prefix 'releases/' listed {sorted(released)!r}, expected only "
        f"{sorted(_KEYS[:2])!r}: not {_KEYS[3]!r}, which holds the prefix past its start, and "
        f"not the other bucket's {_ELSEWHERE!r}"
    )

    drafts = _listed(cd, app, s3Bucket=bucket, s3KeyPrefix="drafts/")
    assert drafts == [("S3", bucket, _KEYS[2])], (
        f"filtering by bucket and prefix 'drafts/' listed {drafts!r}, expected only {_KEYS[2]!r}"
    )

    archived = _listed(cd, app, s3Bucket=bucket, s3KeyPrefix="archive/")
    assert archived == [("S3", bucket, _KEYS[3])], (
        f"filtering by bucket and prefix 'archive/' listed {archived!r}, expected only {_KEYS[3]!r}"
    )

    nothing = _listed(cd, app, s3Bucket=bucket, s3KeyPrefix="staging/")
    assert nothing == [], (
        f"a prefix no registered key starts with listed {nothing!r}, expected no revisions"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
