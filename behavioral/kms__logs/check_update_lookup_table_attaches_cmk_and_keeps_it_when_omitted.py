"""update-lookup-table-attaches-cmk-and-keeps-it-when-omitted."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-lookup-table-attaches-cmk-and-keeps-it-when-omitted"
GROUP = "lookup-table-encryption"
SERVICES = ["kms", "logs"]

_FIRST = "code,meaning\nE1,disk full\n"
_SECOND = "code,meaning\nE1,disk full\nE2,link down\n"
_THIRD = "code,meaning\nE3,fan stalled\n"


def _ignore_missing(fn, code: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != code:
            raise


def _remove_table(logs, arn: str) -> None:
    """Delete the table, then poll until it reads as missing so the key outlives it."""
    _ignore_missing(lambda: logs.delete_lookup_table(lookupTableArn=arn),
                    "ResourceNotFoundException")
    limit = time.monotonic() + 60
    while time.monotonic() < limit:
        try:
            logs.get_lookup_table(lookupTableArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2)
    raise AssertionError("the lookup table was still readable a minute after its delete")


def _policy_for(account: str, region: str, partition: str, table_arn: str) -> str:
    """Owner keeps full control; Logs may use the key only for this one table's context."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Effect": "Allow", "Principal": {"Service": f"logs.{region}.amazonaws.com"},
             "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": "*",
             "Condition": {"StringEquals": {"kms:EncryptionContext:aws:logs:arn": table_arn}}},
        ],
    })


def _read_until(logs, arn: str, want_key: str, want_body: str) -> dict:
    """GetLookupTable until it reports ``want_key`` and ``want_body``; the change can lag."""
    limit = time.monotonic() + 300
    while True:
        got = logs.get_lookup_table(lookupTableArn=arn)
        if got.get("kmsKeyId") == want_key and got.get("tableBody") == want_body:
            return got
        if time.monotonic() > limit:
            raise AssertionError(
                f"GetLookupTable still reports kmsKeyId {got.get('kmsKeyId')!r} and body "
                f"{got.get('tableBody')!r} 300 s after the update"
            )
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """UpdateLookupTable attaches a customer KMS key to a table created without one, and a later
    update that omits kmsKeyId replaces the rows and keeps that key.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatchLogs/latest/APIReference/API_UpdateLookupTable.html
    """
    logs = ctx.client("logs")
    kms = ctx.client("kms")

    name = ctx.unique_name("sim2real_xsvc_ltupd_").replace("-", "_")
    key = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-ltupd-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key: _ignore_missing(
        lambda: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7), "NotFoundException"))
    partition = key.split(":")[1]
    table_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:lookup-table:{name}"
    kms.put_key_policy(KeyId=key, PolicyName="default",
                       Policy=_policy_for(ctx.account, ctx.region, partition, table_arn))

    arn = logs.create_lookup_table(lookupTableName=name, tableBody=_FIRST,
                                   tags={"sim2real": CHECK})["lookupTableArn"]
    ctx.on_cleanup(lambda a=arn: _remove_table(logs, a))

    plain = logs.get_lookup_table(lookupTableArn=arn)
    assert "kmsKeyId" not in plain, (
        f"a table created without a key reports kmsKeyId {plain.get('kmsKeyId')!r}"
    )
    assert plain["tableBody"] == _FIRST, f"initial body read back as {plain['tableBody']!r}"

    logs.update_lookup_table(lookupTableArn=arn, tableBody=_SECOND, kmsKeyId=key)
    keyed = _read_until(logs, arn, key, _SECOND)
    assert keyed["lookupTableName"] == name, (
        f"the update changed the table name to {keyed['lookupTableName']!r}"
    )

    logs.update_lookup_table(lookupTableArn=arn, tableBody=_THIRD)
    kept = _read_until(logs, arn, key, _THIRD)
    assert "E1" not in kept["tableBody"], (
        f"a full-replacement update kept earlier rows: {kept['tableBody']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
