"""snapshot-copy-grant-issues-an-encrypt-grant-to-redshift-and-delete-retires-it."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snapshot-copy-grant-issues-an-encrypt-grant-to-redshift-and-delete-retires-it"
GROUP = "snapshot-copy-grants"
SERVICES = ["kms", "redshift"]



def _cap(ctx, wanted):
    """A wait bound no longer than the runner allows, never under 5 s."""
    left = ctx.time_left()
    return wanted if left is None else max(5.0, min(wanted, left - 30.0))


def _wait_for(ctx, probe, accept, *, budget_s, label):
    """Read probe() until accept(result) holds; pauses back off from 1 s to 8 s."""
    stop = time.monotonic() + _cap(ctx, budget_s)
    pause = 1.0
    while True:
        result = probe()
        if accept(result):
            return result
        if time.monotonic() >= stop:
            raise AssertionError(f"{label}: condition not met in time; last read {result!r}")
        time.sleep(pause)
        pause = min(pause * 2, 8.0)


def _key_grants(kms, key_id):
    """Every grant on the key, across pages, as (grantee, retiring, operations, issuer) tuples."""
    rows = []
    for page in kms.get_paginator("list_grants").paginate(KeyId=key_id):
        for g in page["Grants"]:
            rows.append((
                g.get("GranteePrincipal"),
                g.get("RetiringPrincipal"),
                tuple(sorted(g.get("Operations", []))),
                g.get("IssuingAccount"),
            ))
    return rows


def _drop_copy_grant(rs, kms, name, key_id, principal):
    """Delete the copy grant, then wait until KMS no longer lists Redshift's grant on the key."""
    try:
        rs.delete_snapshot_copy_grant(SnapshotCopyGrantName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "SnapshotCopyGrantNotFoundFault":
            raise
    stop = time.monotonic() + 120.0
    while any(
        g.get("GranteePrincipal") == principal
        for page in kms.get_paginator("list_grants").paginate(KeyId=key_id)
        for g in page["Grants"]
    ):
        if time.monotonic() >= stop:
            raise AssertionError("Redshift's KMS grant was not retired after the copy grant was deleted")
        time.sleep(2.0)


def _schedule_key_removal(kms, key_id):
    """Schedule the key for deletion after the shortest window; a key already pending is accepted
    only once DescribeKey shows it pending."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
        if state != "PendingDeletion":
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A snapshot copy grant on a customer managed key appears in KMS as an Encrypt grant held and
    retirable by the regional Redshift service principal, and deleting the copy grant retires it.
    """
    kms = ctx.client("kms")
    rs = ctx.client("redshift")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    redshift_principal = f"redshift.{ctx.region}.amazonaws.com"

    meta = kms.create_key(
        Description="sim2real snapshot copy grant target",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id, key_arn = meta["KeyId"], meta["Arn"]
    # Registered first, so it runs after the copy grant is gone.
    ctx.on_cleanup(lambda k=key_id: _schedule_key_removal(kms, k))

    assert _key_grants(kms, key_id) == [], "a key created moments ago already carries grants"

    grant_name = ctx.unique_name("sim2real-xsvc-scg-").lower()
    made = rs.create_snapshot_copy_grant(
        SnapshotCopyGrantName=grant_name,
        KmsKeyId=key_arn,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["SnapshotCopyGrant"]
    ctx.on_cleanup(
        lambda n=grant_name, k=key_id: _drop_copy_grant(rs, kms, n, k, redshift_principal)
    )
    assert made["KmsKeyId"] == key_arn, f"the copy grant names key {made['KmsKeyId']!r}, not the one passed"

    listed = _wait_for(
        ctx,
        lambda: rs.describe_snapshot_copy_grants(SnapshotCopyGrantName=grant_name)["SnapshotCopyGrants"],
        bool,
        budget_s=60.0,
        label="the copy grant in DescribeSnapshotCopyGrants",
    )
    assert [(g["SnapshotCopyGrantName"], g["KmsKeyId"]) for g in listed] == [(grant_name, key_arn)], (
        f"DescribeSnapshotCopyGrants returned {len(listed)} grant(s) not matching the one created"
    )

    expected = (
        redshift_principal,
        redshift_principal,
        ("Encrypt",),
        f"arn:{partition}:iam::{ctx.account}:root",
    )
    on_key = _wait_for(
        ctx,
        lambda: _key_grants(kms, key_id),
        lambda rows: any(r[0] == redshift_principal for r in rows),
        budget_s=120.0,
        label="KMS grant for Redshift on the key",
    )
    assert on_key == [expected], f"the key's grants after the copy grant are {on_key!r}, expected [{expected!r}]"

    rs.delete_snapshot_copy_grant(SnapshotCopyGrantName=grant_name)
    after = _wait_for(
        ctx,
        lambda: _key_grants(kms, key_id),
        lambda rows: not any(r[0] == redshift_principal for r in rows),
        budget_s=120.0,
        label="KMS grant for Redshift retired",
    )
    assert after == [], f"after deleting the copy grant the key still carries {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
