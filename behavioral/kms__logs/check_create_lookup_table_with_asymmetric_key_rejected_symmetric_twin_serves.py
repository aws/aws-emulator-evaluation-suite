"""create-lookup-table-with-asymmetric-key-rejected-symmetric-twin-serves."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-lookup-table-with-asymmetric-key-rejected-symmetric-twin-serves"
GROUP = "lookup-table-encryption"
SERVICES = ["kms", "logs"]

_BODY = "region_code,region_label\nnw,northwest\nse,southeast\n"
_KMS_SUFFIX = " (Service: "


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


def _key_policy(account: str, region: str) -> str:
    """Owner administration plus CloudWatch Logs use, bound to this account's lookup-table context."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "OwnerAdmin", "Effect": "Allow",
             "Principal": {"AWS": account},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "LogsLookupTables", "Effect": "Allow",
             "Principal": {"Service": f"logs.{region}.amazonaws.com"},
             "Action": ["kms:Encrypt", "kms:Decrypt", "kms:GenerateDataKey*", "kms:DescribeKey"],
             "Resource": "*",
             "Condition": {"StringLike": {
                 "kms:EncryptionContext:aws:logs:arn":
                     f"arn:*:logs:{region}:{account}:lookup-table:sim2real_xsvc_*"}}},
        ],
    })


def _make_key(ctx, kms, policy: str, spec: str) -> str:
    """A key of ``spec`` for encryption, scheduled for deletion at the end."""
    meta = kms.create_key(
        Description=f"sim2real lookup table key {spec}", KeySpec=spec, KeyUsage="ENCRYPT_DECRYPT",
        Policy=policy, Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(_teardown(
        lambda kid=meta["KeyId"]: kms.schedule_key_deletion(KeyId=kid, PendingWindowInDays=7),
        "NotFoundException"))
    return meta["Arn"]


def _drop_table(logs, arn: str) -> None:
    """Delete a lookup table and wait until reads report it gone."""
    try:
        logs.delete_lookup_table(lookupTableArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 60
    while True:
        try:
            logs.get_lookup_table(lookupTableArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("lookup table still readable 60 s after its delete")
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of a refused call; an accepted call fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted, expected a refusal: {result!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateLookupTable refuses an asymmetric KMS key and stores no table under that name,
    while the same call with a symmetric key creates the table and serves its body back.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/encrypt-lookup-tables-kms.html
    """
    kms = ctx.client("kms")
    logs = ctx.client("logs")
    policy = _key_policy(ctx.account, ctx.region)

    rsa_arn = _make_key(ctx, kms, policy, "RSA_2048")
    sym_arn = _make_key(ctx, kms, policy, "SYMMETRIC_DEFAULT")
    partition = sym_arn.split(":")[1]
    rsa_meta = kms.describe_key(KeyId=rsa_arn)["KeyMetadata"]
    assert (rsa_meta["KeySpec"], rsa_meta["KeyUsage"]) == ("RSA_2048", "ENCRYPT_DECRYPT"), (
        f"the asymmetric key reports {rsa_meta['KeySpec']!r}/{rsa_meta['KeyUsage']!r}")

    control = ctx.unique_name("sim2real_xsvc_ltc").replace("-", "_")
    refused = ctx.unique_name("sim2real_xsvc_ltr").replace("-", "_")
    arn_base = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:lookup-table:"

    ctx.on_cleanup(lambda: _drop_table(logs, arn_base + control))
    made = logs.create_lookup_table(lookupTableName=control, tableBody=_BODY, kmsKeyId=sym_arn,
                                    tags={"sim2real": CHECK})
    assert made["lookupTableArn"] == arn_base + control, (
        f"the control table's ARN was {made['lookupTableArn']!r}")
    got = logs.get_lookup_table(lookupTableArn=arn_base + control)
    assert (got.get("kmsKeyId"), got["tableBody"]) == (sym_arn, _BODY), (
        f"the control table reports key {got.get('kmsKeyId')!r} and body {got['tableBody']!r}")

    ctx.on_cleanup(lambda: _drop_table(logs, arn_base + refused))
    refusal = _refusal(lambda: logs.create_lookup_table(
        lookupTableName=refused, tableBody=_BODY, kmsKeyId=rsa_arn, tags={"sim2real": CHECK}))
    # The message ends with the KMS call's own request id, which differs on every request.
    graded = (refusal[0], refusal[1].split(_KMS_SUFFIX)[0])
    assert graded == ("InvalidParameterException",
                      f"Failed to validate KMS key '{rsa_arn}': "
                      "You cannot generate a data key with an asymmetric CMK"), (
        f"an asymmetric key gave {refusal!r}")
    absent = _refusal(lambda: logs.get_lookup_table(lookupTableArn=arn_base + refused))
    assert absent == ("ResourceNotFoundException",
                      f"Lookup table '{refused}' not found in account '{ctx.account}'"), (
        f"after the refusal, reading the table gave {absent!r}")

    twin = logs.create_lookup_table(lookupTableName=refused, tableBody=_BODY, kmsKeyId=sym_arn,
                                    tags={"sim2real": CHECK})
    assert twin["lookupTableArn"] == arn_base + refused, (
        f"the symmetric retry's ARN was {twin['lookupTableArn']!r}")
    again = logs.get_lookup_table(lookupTableArn=arn_base + refused)
    assert (again.get("kmsKeyId"), again["tableBody"]) == (sym_arn, _BODY), (
        f"the symmetric retry reports key {again.get('kmsKeyId')!r} and body {again['tableBody']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
