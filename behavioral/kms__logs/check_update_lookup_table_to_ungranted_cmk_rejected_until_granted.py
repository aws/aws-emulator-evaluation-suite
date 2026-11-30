"""update-lookup-table-to-ungranted-cmk-rejected-until-granted."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-lookup-table-to-ungranted-cmk-rejected-until-granted"
GROUP = "lookup-table-encryption"
SERVICES = ["kms", "logs"]

_OLD = "region,tier\nwest,gold\n"
_NEW = "region,tier\nwest,gold\neast,silver\n"


def _ok_if_absent(fn, code: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != code:
            raise


def _refused(fn) -> tuple[str, str]:
    """Code and message of the refusal ``fn`` raises; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call should have been refused; it returned {answer!r}")


def _retire_table(logs, arn: str) -> None:
    """Delete the table and wait until it is not found, so neither key is retired under it."""
    _ok_if_absent(lambda: logs.delete_lookup_table(lookupTableArn=arn),
                  "ResourceNotFoundException")
    end = time.monotonic() + 60
    while True:
        try:
            logs.get_lookup_table(lookupTableArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > end:
            raise AssertionError("DeleteLookupTable did not take effect within 60 s")
        time.sleep(2)


def _policy(account: str, partition: str, logs_statement: dict | None) -> str:
    statements = [{"Effect": "Allow", "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
                   "Action": "kms:*", "Resource": "*"}]
    if logs_statement:
        statements.append(logs_statement)
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _logs_grant(region: str, table_arn: str) -> dict:
    return {"Effect": "Allow", "Principal": {"Service": f"logs.{region}.amazonaws.com"},
            "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": "*",
            "Condition": {"StringEquals": {"kms:EncryptionContext:aws:logs:arn": table_arn}}}


def _new_key(ctx, kms) -> str:
    arn = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-ltgrant-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=arn: _ok_if_absent(
        lambda: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7), "NotFoundException"))
    return arn


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Re-keying a lookup table to a key Logs holds no grant on is refused and leaves the old key
    and rows in place; once the key policy grants Logs that table, the identical update succeeds.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/encrypt-lookup-tables-kms.html
    """
    logs = ctx.client("logs")
    kms = ctx.client("kms")

    name = ctx.unique_name("sim2real_xsvc_ltgrant_").replace("-", "_")
    first_key = _new_key(ctx, kms)
    second_key = _new_key(ctx, kms)
    partition = first_key.split(":")[1]
    table_arn = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:lookup-table:{name}"
    kms.put_key_policy(KeyId=first_key, PolicyName="default",
                       Policy=_policy(ctx.account, partition, _logs_grant(ctx.region, table_arn)))
    kms.put_key_policy(KeyId=second_key, PolicyName="default",
                       Policy=_policy(ctx.account, partition, None))

    arn = logs.create_lookup_table(lookupTableName=name, tableBody=_OLD, kmsKeyId=first_key,
                                   tags={"sim2real": CHECK})["lookupTableArn"]
    ctx.on_cleanup(lambda a=arn: _retire_table(logs, a))

    def _rekey():
        return logs.update_lookup_table(lookupTableArn=arn, tableBody=_NEW, kmsKeyId=second_key)

    code, message = _refused(_rekey)
    # The message names the new key as an ARN or a bare id; either form ends in the key id.
    assert code == "AccessDeniedException", (
        f"UpdateLookupTable to a key without a Logs grant answered {code!r}: {message!r}"
    )
    key_id = second_key.rsplit("/", 1)[-1]
    assert (message.startswith("Insufficient permissions to use KMS key '")
            and message.endswith(f"{key_id}'")), f"the refusal message reads {message!r}"
    held = logs.get_lookup_table(lookupTableArn=arn)
    assert held["tableBody"] == _OLD, f"the refused update replaced the rows: {held['tableBody']!r}"
    assert held.get("kmsKeyId") == first_key, (
        "the refused update moved the table off its original key "
        f"(still on it: {held.get('kmsKeyId') == first_key!r}, on the new one: "
        f"{held.get('kmsKeyId') == second_key!r})"
    )

    kms.put_key_policy(KeyId=second_key, PolicyName="default",
                       Policy=_policy(ctx.account, partition, _logs_grant(ctx.region, table_arn)))
    # A key policy change propagates within seconds; retry only the refusal it lifts.
    for attempt in range(8):
        try:
            _rekey()
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))

    limit = time.monotonic() + 300
    while True:
        after = logs.get_lookup_table(lookupTableArn=arn)
        if (after.get("kmsKeyId"), after["tableBody"]) == (second_key, _NEW):
            break
        if time.monotonic() > limit:
            raise AssertionError(
                f"after the granted update the table reads body {after['tableBody']!r}, "
                f"on the new key: {after.get('kmsKeyId') == second_key!r}"
            )
        time.sleep(2)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
