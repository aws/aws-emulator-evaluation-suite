"""create-lookup-table-with-cmk-scoped-to-other-table-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-lookup-table-with-cmk-scoped-to-other-table-rejected"
GROUP = "lookup-table-encryption"
SERVICES = ["kms", "logs"]

_ROWS = "host,rack\nweb1,r01\nweb2,r02\n"


def _swallow_not_found(fn, code: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != code:
            raise


def _error_of(fn) -> tuple[str, str]:
    """The (code, message) AWS refused ``fn`` with; raises when it succeeds instead."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, got a successful response {resp!r}")


def _delete_and_confirm(logs, arn: str) -> None:
    """DeleteLookupTable, then wait for not-found so the key's deletion is scheduled after."""
    _swallow_not_found(lambda: logs.delete_lookup_table(lookupTableArn=arn),
                       "ResourceNotFoundException")
    stop = time.monotonic() + 60
    while True:
        try:
            logs.get_lookup_table(lookupTableArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError("lookup table still present a minute after DeleteLookupTable")
        time.sleep(2)


def _listed_names(logs, prefix: str) -> set[str]:
    """Every lookup table name under ``prefix``, across all pages."""
    names: set[str] = set()
    token = None
    for _ in range(20):
        kwargs = {"lookupTableNamePrefix": prefix}
        if token:
            kwargs["nextToken"] = token
        page = logs.describe_lookup_tables(**kwargs)
        names.update(t["lookupTableName"] for t in page["lookupTables"])
        token = page.get("nextToken")
        if not token:
            break
    return names


def _scoped_policy(account: str, region: str, partition: str, allowed_table_arn: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Sid": "AccountAdmin", "Effect": "Allow",
             "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
             "Action": "kms:*", "Resource": "*"},
            {"Sid": "OneTableOnly", "Effect": "Allow",
             "Principal": {"Service": f"logs.{region}.amazonaws.com"},
             "Action": ["kms:GenerateDataKey", "kms:Decrypt"], "Resource": "*",
             "Condition": {"StringEquals": {
                 "kms:EncryptionContext:aws:logs:arn": allowed_table_arn}}},
        ],
    })


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A key whose policy lets Logs use it only for one lookup table's encryption context refuses
    CreateLookupTable under any other name, creating nothing, while the named table is accepted.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/encrypt-lookup-tables-kms.html
    """
    logs = ctx.client("logs")
    kms = ctx.client("kms")

    allowed = ctx.unique_name("sim2real_xsvc_ltok_").replace("-", "_")
    other = ctx.unique_name("sim2real_xsvc_ltno_").replace("-", "_")
    key = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-ltscope-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key: _swallow_not_found(
        lambda: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7), "NotFoundException"))
    partition = key.split(":")[1]
    prefix = f"arn:{partition}:logs:{ctx.region}:{ctx.account}:lookup-table:"
    allowed_arn, other_arn = prefix + allowed, prefix + other
    kms.put_key_policy(KeyId=key, PolicyName="default",
                       Policy=_scoped_policy(ctx.account, ctx.region, partition, allowed_arn))

    # Registered first: if the refusal is wrongly accepted, the stray table is still deleted.
    ctx.on_cleanup(lambda a=other_arn: _delete_and_confirm(logs, a))
    code, message = _error_of(lambda: logs.create_lookup_table(
        lookupTableName=other, tableBody=_ROWS, kmsKeyId=key, tags={"sim2real": CHECK}))
    # The message names the key as an ARN or a bare id; either form ends in the key id.
    assert code == "AccessDeniedException", (
        f"CreateLookupTable under a key scoped to another table answered {code!r}: {message!r}"
    )
    key_id = key.rsplit("/", 1)[-1]
    assert (message.startswith("Insufficient permissions to use KMS key '")
            and message.endswith(f"{key_id}'")), f"the refusal message reads {message!r}"
    code, message = _error_of(lambda: logs.get_lookup_table(lookupTableArn=other_arn))
    assert code == "ResourceNotFoundException", (
        f"after the refused create, GetLookupTable answered {code!r}: {message!r}"
    )
    # The not-found message names the table and then the owning account.
    assert (message.startswith(f"Lookup table '{other}' not found in account '")
            and message.endswith(f"{ctx.account}'")), f"the not-found message reads {message!r}"

    made = logs.create_lookup_table(lookupTableName=allowed, tableBody=_ROWS, kmsKeyId=key,
                                    tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda a=made["lookupTableArn"]: _delete_and_confirm(logs, a))
    read = logs.get_lookup_table(lookupTableArn=allowed_arn)
    assert (read.get("kmsKeyId"), read["tableBody"]) == (key, _ROWS), (
        f"the in-scope table read back body {read['tableBody']!r}, key matches "
        f"{read.get('kmsKeyId') == key!r}"
    )

    # A list read after the write may lag; poll until the in-scope table is listed.
    stop = time.monotonic() + 60
    while True:
        names = _listed_names(logs, "sim2real_xsvc_lt")
        if allowed in names or time.monotonic() > stop:
            break
        time.sleep(2)
    assert allowed in names and other not in names, (
        f"DescribeLookupTables lists the in-scope table: {allowed in names!r}, "
        f"the refused one: {other in names!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
