"""replication-tag-filter-selects-only-objects-carrying-every-tag-at-upload."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "replication-tag-filter-selects-only-objects-carrying-every-tag-at-upload"
GROUP = "replication"
SERVICES = ["s3"]

_RULE_TAGS = {"class": "finance", "stage": "final"}


def _remaining(ctx, reserve_s: float, floor_s: float = 20.0) -> float:
    """Seconds a wait may take: the check's budget less ``reserve_s``, never below ``floor_s``."""
    left = ctx.time_left()
    return max(floor_s, (300.0 if left is None else left) - reserve_s)


def _status(s3, bucket: str, key: str):
    """The ReplicationStatus HeadObject reports for ``key`` (None when S3 sets none)."""
    return s3.head_object(Bucket=bucket, Key=key).get("ReplicationStatus")


def _missing(s3, bucket: str, key: str) -> bool:
    """True when HeadObject answers 404 for ``key``."""
    try:
        s3.head_object(Bucket=bucket, Key=key)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "404":
            return True
        raise
    return False


def _wait_replicated(ctx, s3, source: str, dest: str, keys: list[str]) -> None:
    """Poll until every key reads COMPLETED at the source and exists in the destination."""
    deadline = time.monotonic() + _remaining(ctx, 90.0)
    pending = list(keys)
    seen: dict = {}
    while pending:
        for key in list(pending):
            seen[key] = _status(s3, source, key)
            if seen[key] == "COMPLETED" and not _missing(s3, dest, key):
                pending.remove(key)
        if not pending:
            return
        if time.monotonic() > deadline:
            raise AssertionError(
                f"{len(pending)} selected object(s) never finished replicating; last source "
                f"statuses {[(k, seen[k]) for k in pending]!r}"
            )
        time.sleep(2.0)


def _new_bucket(ctx, s3, name: str) -> str:
    """A versioned, tagged bucket whose teardown drains every version first."""
    params = {"Bucket": name}
    # us-east-1 is the one Region whose CreateBucket takes no LocationConstraint.
    if ctx.region != "us-east-1":
        params["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**params)
    ctx.on_cleanup(lambda b=name: _drain_bucket(s3, b))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    return name


def _drain_bucket(s3, bucket: str) -> None:
    """Delete every version and marker, then the bucket; a late replica gets a few more passes."""
    for attempt in range(6):
        try:
            for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
                doomed = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                          for v in page.get("Versions", []) + page.get("DeleteMarkers", [])]
                if doomed:
                    out = s3.delete_objects(Bucket=bucket, Delete={"Objects": doomed, "Quiet": True})
                    if out.get("Errors"):
                        raise AssertionError(f"version deletes failed in teardown: {out['Errors']!r}")
            s3.delete_bucket(Bucket=bucket)
            return
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "NoSuchBucket":
                return
            if code != "BucketNotEmpty" or attempt == 5:
                raise
        time.sleep(2.0 * (attempt + 1))


def _replication_role(ctx, source: str, dest: str) -> str:
    """An IAM role S3 assumes to copy ``source`` into ``dest``, with an inline policy."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-repl-role-")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "s3.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(iam, name))
    access = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": ["s3:GetReplicationConfiguration", "s3:ListBucket"],
         "Resource": f"arn:aws:s3:::{source}"},
        {"Effect": "Allow",
         "Action": ["s3:GetObjectVersionForReplication", "s3:GetObjectVersionAcl",
                    "s3:GetObjectVersionTagging"],
         "Resource": f"arn:aws:s3:::{source}/*"},
        {"Effect": "Allow",
         "Action": ["s3:ReplicateObject", "s3:ReplicateDelete", "s3:ReplicateTags"],
         "Resource": f"arn:aws:s3:::{dest}/*"},
    ]}
    iam.put_role_policy(RoleName=name, PolicyName="replicate", PolicyDocument=json.dumps(access))
    return arn


def _delete_role(iam, name: str) -> None:
    """Remove the inline policy and the role; NoSuchEntity means already gone."""
    for undo in (lambda: iam.delete_role_policy(RoleName=name, PolicyName="replicate"),
                 lambda: iam.delete_role(RoleName=name)):
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _apply_replication(ctx, s3, source: str, config: dict) -> None:
    """PutBucketReplication, retried while a just-created role is not yet accepted."""
    deadline = time.monotonic() + _remaining(ctx, 200.0)
    for attempt in range(10):
        try:
            s3.put_bucket_replication(Bucket=source, ReplicationConfiguration=config)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidArgument" or attempt == 9 \
                    or time.monotonic() > deadline:
                raise
        time.sleep(min(2.0 * (attempt + 1), 10.0))


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """A replication filter of two tags copies only objects uploaded carrying both (extra tags
    allowed), with their tags; one matching tag, or both added after the upload, copies nothing.

    Reference: https://docs.aws.amazon.com/AmazonS3/latest/userguide/replication-add-config.html
    """
    s3 = ctx.client("s3")
    dest = ctx.unique_name("sim2real-repltag-dst-")
    source = ctx.unique_name("sim2real-repltag-src-")
    # The role is created first so that it is deleted last, after both buckets are gone.
    role_arn = _replication_role(ctx, source, dest)
    _new_bucket(ctx, s3, dest)
    _new_bucket(ctx, s3, source)

    tag_list = [{"Key": k, "Value": v} for k, v in sorted(_RULE_TAGS.items())]
    config = {"Role": role_arn, "Rules": [{
        "ID": "both-tags", "Status": "Enabled", "Priority": 1,
        "Filter": {"And": {"Tags": tag_list}},
        "DeleteMarkerReplication": {"Status": "Disabled"},
        "Destination": {"Bucket": f"arn:aws:s3:::{dest}"}}]}
    _apply_replication(ctx, s3, source, config)
    ctx.on_cleanup(lambda: s3.delete_bucket_replication(Bucket=source))
    stored = s3.get_bucket_replication(Bucket=source)["ReplicationConfiguration"]["Rules"]
    stored_tags = sorted((t["Key"], t["Value"]) for t in stored[0]["Filter"]["And"]["Tags"])
    assert len(stored) == 1 and stored_tags == sorted(_RULE_TAGS.items()), (
        f"GetBucketReplication returned filters {[r.get('Filter') for r in stored]!r}"
    )
    # fixed-wait: a new role's inline policy takes effect for S3's replication with no signal to poll
    time.sleep(10.0)

    uploads = {
        "reports/one-tag.txt": "class=finance",
        "reports/both-tags.txt": "class=finance&stage=final",
        "reports/extra-tag.txt": "class=finance&owner=ops&stage=final",
    }
    for key, tagging in uploads.items():
        s3.put_object(Bucket=source, Key=key, Body=f"payload for {key}".encode(), Tagging=tagging)
    late = "reports/tagged-later.txt"
    s3.put_object(Bucket=source, Key=late, Body=b"tagged after the upload")
    s3.put_object_tagging(Bucket=source, Key=late, Tagging={"TagSet": tag_list})
    late_tags = s3.get_object_tagging(Bucket=source, Key=late)["TagSet"]
    assert sorted((t["Key"], t["Value"]) for t in late_tags) == sorted(_RULE_TAGS.items()), (
        f"the later tagging of {late!r} stored {late_tags!r}"
    )
    # Written after the late tagging, so its replica landing bounds any copy of the late object.
    closing = "reports/written-last.txt"
    uploads[closing] = "class=finance&stage=final"
    s3.put_object(Bucket=source, Key=closing, Body=f"payload for {closing}".encode(),
                  Tagging=uploads[closing])

    selected = ["reports/both-tags.txt", "reports/extra-tag.txt", closing]
    _wait_replicated(ctx, s3, source, dest, selected)
    for key in selected:
        replica = s3.get_object(Bucket=dest, Key=key)
        assert replica["ReplicationStatus"] == "REPLICA", (
            f"the destination copy of {key!r} reports ReplicationStatus "
            f"{replica.get('ReplicationStatus')!r}, expected 'REPLICA'"
        )
        assert replica["Body"].read() == f"payload for {key}".encode(), (
            f"the replica of {key!r} has other bytes"
        )
        want = sorted(tuple(pair.split("=")) for pair in uploads[key].split("&"))
        got = sorted((t["Key"], t["Value"]) for t in
                     s3.get_object_tagging(Bucket=dest, Key=key)["TagSet"])
        assert got == want, f"the replica of {key!r} carries tags {got!r}, expected {want!r}"

    for key in ("reports/one-tag.txt", late):
        status = _status(s3, source, key)
        assert status is None, (
            f"{key!r} was not uploaded with both rule tags, yet reports ReplicationStatus {status!r}"
        )
        assert _missing(s3, dest, key), f"{key!r} was copied although the rule does not select it"
    listed = sorted(
        obj["Key"]
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=dest)
        for obj in page.get("Contents", [])
    )
    assert listed == sorted(selected), (
        f"the destination lists {listed!r}; expected exactly the selected keys {selected!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
