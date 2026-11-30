"""cli-create-key-without-options-prints-a-symmetric-key-logs-can-use."""
from __future__ import annotations

import json
import re
import subprocess
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "cli-create-key-without-options-prints-a-symmetric-key-logs-can-use"
GROUP = "lookup-table-encryption"
SERVICES = ["kms", "logs"]

_CSV = "sku,shelf\nA-1,top\nB-2,bottom\n"


_FAILED_TEARDOWNS: list = []


def _on_cleanup(ctx, fn):
    """Register a teardown; a failing one is noted, so no key it may still use is scheduled for deletion."""

    def teardown():
        try:
            fn()
        except Exception:
            _FAILED_TEARDOWNS.append(fn)
            raise

    ctx.on_cleanup(teardown)


def _schedule_key_deletion(kms, **kwargs):
    """Schedule a key's deletion unless a teardown before it failed and may have left a resource using the key."""
    if _FAILED_TEARDOWNS:
        raise RuntimeError(
            f"{len(_FAILED_TEARDOWNS)} teardown(s) failed before this key's deletion; the key stays enabled"
        )
    return kms.schedule_key_deletion(**kwargs)


def _time_left(ctx) -> float:
    """Seconds the runner leaves this check, or 300 s outside a runner's budget."""
    left = ctx.time_left()
    return 300.0 if left is None else left


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on a not-found code."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _aws(ctx, *args: str) -> dict:
    """Run one AWS CLI command against the target and parse its JSON output."""
    proc = subprocess.run(
        ["aws", *args, "--region", ctx.region, "--output", "json"],
        env=ctx.subprocess_env(), capture_output=True, text=True,
        timeout=max(10.0, min(120.0, _time_left(ctx))),
    )
    assert proc.returncode == 0, f"aws {args[0]} {args[1]} exited {proc.returncode}: {proc.stderr[-400:]}"
    return json.loads(proc.stdout) if proc.stdout.strip() else {}


def _remove_table(logs, arn: str, budget_s: float) -> None:
    """Delete the lookup table and poll until it reads as not found."""
    _teardown(lambda: logs.delete_lookup_table(lookupTableArn=arn), "ResourceNotFoundException")()
    stop = time.monotonic() + budget_s
    while True:
        try:
            logs.get_lookup_table(lookupTableArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError("lookup table still readable after DeleteLookupTable")
        time.sleep(2)


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:data-plane",
      "plane:control", "plane:data", "dp:api")
def run(ctx) -> None:
    """`aws kms create-key` with no options prints an enabled CUSTOMER key, SYMMETRIC_DEFAULT and
    ENCRYPT_DECRYPT, that `aws logs create-lookup-table --kms-key-id` then encrypts a table with.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/encrypt-lookup-tables-kms.html
    """
    _FAILED_TEARDOWNS.clear()
    from fidelity_tests_runner import require_tools

    require_tools("aws")
    kms = ctx.client("kms")
    logs = ctx.client("logs")

    printed = _aws(ctx, "kms", "create-key")["KeyMetadata"]
    key_arn = printed["Arn"]
    _on_cleanup(ctx, _teardown(
        lambda k=key_arn: _schedule_key_deletion(kms, KeyId=k, PendingWindowInDays=7),
        "NotFoundException"))
    shaped = re.fullmatch(
        rf"arn:(aws[a-z-]*):kms:{re.escape(ctx.region)}:{ctx.account}:key/"
        r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})", key_arn)
    assert shaped, "create-key printed an Arn not shaped as a key in this Region and account"
    assert printed["KeyId"] == shaped.group(2), "create-key printed a KeyId other than its Arn's suffix"
    kms.tag_resource(KeyId=key_arn, Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])

    shown = {f: printed.get(f) for f in (
        "KeyUsage", "CustomerMasterKeySpec", "KeyManager", "KeyState", "Enabled", "Origin")}
    assert shown == {
        "KeyUsage": "ENCRYPT_DECRYPT", "CustomerMasterKeySpec": "SYMMETRIC_DEFAULT",
        "KeyManager": "CUSTOMER", "KeyState": "Enabled", "Enabled": True, "Origin": "AWS_KMS",
    }, f"create-key printed {shown!r}"

    stored = kms.describe_key(KeyId=printed["KeyId"])["KeyMetadata"]
    assert stored["Arn"] == key_arn, "DescribeKey by the printed KeyId names another key ARN"
    read_back = {f: stored.get(f) for f in (
        "KeyManager", "Enabled", "KeyState", "KeySpec", "CustomerMasterKeySpec", "KeyUsage",
        "Origin", "EncryptionAlgorithms", "MultiRegion", "Description")}
    assert read_back == {
        "KeyManager": "CUSTOMER", "Enabled": True, "KeyState": "Enabled",
        "KeySpec": "SYMMETRIC_DEFAULT", "CustomerMasterKeySpec": "SYMMETRIC_DEFAULT",
        "KeyUsage": "ENCRYPT_DECRYPT", "Origin": "AWS_KMS",
        "EncryptionAlgorithms": ["SYMMETRIC_DEFAULT"], "MultiRegion": False, "Description": "",
    }, f"DescribeKey of the option-less key reads {read_back!r}"

    name = ctx.unique_name("sim2real_xsvc_ltcli_").replace("-", "_")
    partition = shaped.group(1)
    table_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:lookup-table:{name}"
    kms.put_key_policy(KeyId=key_arn, PolicyName="default", Policy=json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "Owner", "Effect": "Allow",
             "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "LogsTable", "Effect": "Allow",
             "Principal": {"Service": f"logs.{ctx.region}.amazonaws.com"},
             "Action": ["kms:Decrypt", "kms:GenerateDataKey"], "Resource": "*",
             "Condition": {"StringEquals": {"kms:EncryptionContext:aws:logs:arn": table_arn}}},
        ],
    }))

    _on_cleanup(ctx, lambda: _remove_table(logs, table_arn, max(10.0, min(60.0, _time_left(ctx)))))
    out = _aws(ctx, "logs", "create-lookup-table", "--lookup-table-name", name,
               "--table-body", _CSV, "--kms-key-id", key_arn, "--tags", f"sim2real={CHECK}")
    assert out.get("lookupTableArn") == table_arn, (
        f"create-lookup-table printed an ARN for this name: {out.get('lookupTableArn') == table_arn!r}"
    )

    read = logs.get_lookup_table(lookupTableArn=table_arn)
    assert (read.get("kmsKeyId"), read["tableBody"]) == (key_arn, _CSV), (
        f"the table reads body {read['tableBody']!r}, key matches {read.get('kmsKeyId') == key_arn!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
