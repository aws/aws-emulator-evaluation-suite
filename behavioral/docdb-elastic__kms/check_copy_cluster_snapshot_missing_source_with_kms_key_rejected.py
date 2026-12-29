"""copy-cluster-snapshot-missing-source-with-kms-key-rejected."""
from __future__ import annotations

import uuid

from behavioral_harness import tags
from botocore.exceptions import ClientError

CHECK = "copy-cluster-snapshot-missing-source-with-kms-key-rejected"
GROUP = "encryption"
SERVICES = ["docdb-elastic", "kms"]

_PLAINTEXT = b"snapshot copy key probe"


def _schedule_key_deletion(kms, key_id: str) -> None:
    """Schedule the key for deletion in 7 days; an already-pending key is accepted only once read."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            if state == "PendingDeletion":
                return
        raise


def _drop_snapshot(client, snapshot_arn: str) -> None:
    try:
        client.delete_cluster_snapshot(snapshotArn=snapshot_arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise


def _snapshot_names(client) -> set:
    names, token = set(), None
    while True:
        page = client.list_cluster_snapshots(**({"nextToken": token} if token else {}))
        names.update(s["snapshotName"] for s in page.get("snapshots", []))
        token = page.get("nextToken")
        if not token:
            return names


def _grants(kms, key_id: str) -> list:
    grants, marker = [], None
    while True:
        page = kms.list_grants(KeyId=key_id, **({"Marker": marker} if marker else {}))
        grants.extend(page["Grants"])
        marker = page.get("NextMarker")
        if not page.get("Truncated"):
            return grants


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CopyClusterSnapshot of a source snapshot that does not exist is refused as not found even with
    a valid symmetric key to re-encrypt under: no copy is listed and the key gains no grant.

    Reference: https://docs.aws.amazon.com/documentdb/latest/developerguide/API_elastic_CopyClusterSnapshot.html
    """
    kms = ctx.client("kms")
    elastic = ctx.client("docdb-elastic")
    target = ctx.unique_name("sim2real-xsvc-copy-")

    key_arn = kms.create_key(
        KeySpec="SYMMETRIC_DEFAULT", Description=f"{target} copy key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: _schedule_key_deletion(kms, k))

    # The key named in the copy is usable: a symmetric round trip succeeds.
    blob = kms.encrypt(KeyId=key_arn, Plaintext=_PLAINTEXT)["CiphertextBlob"]
    back = kms.decrypt(CiphertextBlob=blob)
    assert (back["Plaintext"], back["KeyId"]) == (_PLAINTEXT, key_arn), (
        f"symmetric round trip returned {back['Plaintext']!r} under a different key: "
        f"{back['KeyId'] == key_arn!r}"
    )

    source = f"arn:aws:docdb-elastic:{ctx.region}:{ctx.account}:cluster-snapshot/{uuid.uuid4()}"
    try:
        copied = elastic.copy_cluster_snapshot(
            snapshotArn=source, targetSnapshotName=target, kmsKeyId=key_arn,
            tags={"sim2real": CHECK},
        )
    except ClientError as exc:
        err = exc.response["Error"]
        got = (err["Code"], err.get("Message"))
    else:
        arn = copied["snapshot"]["snapshotArn"]
        ctx.on_cleanup(lambda a=arn: _drop_snapshot(elastic, a))
        raise AssertionError(f"CopyClusterSnapshot of a missing source succeeded: {copied['snapshot']['status']!r}")

    want = ("ResourceNotFoundException", "Unable to find the snapshot")
    assert got == want, f"expected {want!r}, got {got!r}"

    names = _snapshot_names(elastic)
    assert target not in names, f"refused copy {target!r} is listed"
    grants = _grants(kms, key_arn)
    assert grants == [], f"expected no grant on the copy key, got {len(grants)} grant(s)"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
