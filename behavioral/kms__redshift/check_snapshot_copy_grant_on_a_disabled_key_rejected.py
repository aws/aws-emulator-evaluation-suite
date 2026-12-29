"""snapshot-copy-grant-on-a-disabled-key-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "snapshot-copy-grant-on-a-disabled-key-rejected"
GROUP = "snapshot-copy-grants"
SERVICES = ["kms", "redshift"]



def _refused(call):
    """(code, message) of the refusal; a call that succeeds fails the check, naming what it returned."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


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


def _grantees(kms, key_id):
    """Grantee principals of every grant on the key, across pages."""
    return [
        g.get("GranteePrincipal")
        for page in kms.get_paginator("list_grants").paginate(KeyId=key_id)
        for g in page["Grants"]
    ]


def _copy_grant_names(rs):
    """Names of every snapshot copy grant in the Region, across pages."""
    names, marker = [], None
    while True:
        page = rs.describe_snapshot_copy_grants(**({"Marker": marker} if marker else {}))
        names.extend(g["SnapshotCopyGrantName"] for g in page["SnapshotCopyGrants"])
        marker = page.get("Marker")
        if not marker:
            return names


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


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Redshift refuses a snapshot copy grant on a disabled customer managed key and leaves no copy
    grant or KMS grant behind; once the key is enabled again, the identical request is accepted.
    """
    kms = ctx.client("kms")
    rs = ctx.client("redshift")
    redshift_principal = f"redshift.{ctx.region}.amazonaws.com"

    meta = kms.create_key(
        Description="sim2real disabled key for a copy grant",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id, key_arn = meta["KeyId"], meta["Arn"]
    ctx.on_cleanup(lambda k=key_id: _schedule_key_removal(kms, k))

    kms.disable_key(KeyId=key_id)
    state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
    assert state == "Disabled", f"the key reads {state!r} after DisableKey"

    grant_name = ctx.unique_name("sim2real-xsvc-scgoff-").lower()
    # Registered before the request, so a wrongly accepted grant is still removed.
    ctx.on_cleanup(
        lambda n=grant_name, k=key_id: _drop_copy_grant(rs, kms, n, k, redshift_principal)
    )

    def request():
        return rs.create_snapshot_copy_grant(
            SnapshotCopyGrantName=grant_name,
            KmsKeyId=key_arn,
            Tags=[{"Key": "sim2real", "Value": CHECK}],
        )

    code, message = _refused(request)
    assert code == "InvalidParameterValue", f"a copy grant on a disabled key was refused with {code!r}"
    assert message == f"Unable to create snapshot copy grant. The key '{key_arn}' is inaccessible.", (
        f"the refusal message was {message!r}"
    )
    assert grant_name not in _copy_grant_names(rs), "the refused copy grant is listed anyway"
    assert redshift_principal not in _grantees(kms, key_id), "the refused request left a KMS grant for Redshift"

    kms.enable_key(KeyId=key_id)
    _wait_for(
        ctx,
        lambda: kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"],
        lambda s: s == "Enabled",
        budget_s=60.0,
        label="key enabled",
    )
    inaccessible = f"Unable to create snapshot copy grant. The key '{key_arn}' is inaccessible."
    # KMS key state reaches Redshift eventually; retry only the refusal that names the key inaccessible.
    for attempt in range(10):
        try:
            made = request()["SnapshotCopyGrant"]
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if (err["Code"], err.get("Message")) != ("InvalidParameterValue", inaccessible) or attempt == 9:
                raise
            time.sleep(min(20, 2 * 2 ** attempt))
    assert (made["SnapshotCopyGrantName"], made["KmsKeyId"]) == (grant_name, key_arn), (
        "the accepted copy grant does not echo the name and key sent"
    )
    _wait_for(
        ctx,
        lambda: _copy_grant_names(rs),
        lambda names: grant_name in names,
        budget_s=60.0,
        label="the accepted copy grant listed",
    )
    _wait_for(
        ctx,
        lambda: _grantees(kms, key_id),
        lambda found: redshift_principal in found,
        budget_s=120.0,
        label="KMS grant for Redshift after the key is enabled",
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
