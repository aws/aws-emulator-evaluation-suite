"""generate-data-key-through-deleted-alias-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "generate-data-key-through-deleted-alias-rejected"
GROUP = "aliases"
SERVICES = ["kms"]

_CONTEXT = {"bucket": "invoices", "object": "2024/q3.csv"}


def _refusal(call, attempts: int = 10):
    """(code, message) of the first refusal ``call`` answers; raises if every attempt succeeds.

    Alias changes are eventually consistent, so a call right after DeleteAlias may still resolve.
    """
    answered = None
    for _ in range(attempts):
        try:
            answered = call()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
        time.sleep(1)
    raise AssertionError(f"expected a refusal, but the call kept succeeding: {answered!r}")


def _accepted(call, attempts: int = 10):
    """The first successful answer of ``call``, waiting out only NotFoundException."""
    for _ in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise
        time.sleep(1)
    raise AssertionError(f"the alias still did not resolve after {attempts} attempts")


def _round_trips(kms, key_arn: str, data_key: dict) -> bool:
    opened = kms.decrypt(CiphertextBlob=data_key["CiphertextBlob"], EncryptionContext=_CONTEXT)
    return (opened["KeyId"], opened["Plaintext"]) == (key_arn, data_key["Plaintext"])


@tags("axis:rejection", "cap:c1", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """GenerateDataKey through an alias that was deleted is refused as not found while the key itself
    keeps working, and once the alias is recreated the identical call resolves to the key again.
    """
    kms = ctx.client("kms")
    key_arn = kms.create_key(
        KeyUsage="ENCRYPT_DECRYPT",
        KeySpec="SYMMETRIC_DEFAULT",
        Description=ctx.unique_name("sim2real-alias-gdk-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7))

    alias = f"alias/{ctx.unique_name('sim2real-gdk-')}"
    alias_arn = f"arn:aws:kms:{ctx.region}:{ctx.account}:{alias}"

    def drop_alias(name=alias):
        try:
            kms.delete_alias(AliasName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    kms.create_alias(AliasName=alias, TargetKeyId=key_arn)
    ctx.on_cleanup(drop_alias)

    def data_key():
        return kms.generate_data_key(KeyId=alias, KeySpec="AES_256", EncryptionContext=_CONTEXT)

    first = _accepted(data_key)
    assert first["KeyId"] == key_arn, f"the alias resolved to {first['KeyId']!r}, not its target"
    assert _round_trips(kms, key_arn, first), "the data key made through the alias did not decrypt"

    kms.delete_alias(AliasName=alias)
    got = _refusal(data_key)
    assert got == ("NotFoundException", f"Alias {alias_arn} is not found."), (
        f"GenerateDataKey through the deleted alias answered {got!r}"
    )

    direct = kms.generate_data_key(KeyId=key_arn, KeySpec="AES_256", EncryptionContext=_CONTEXT)
    assert _round_trips(kms, key_arn, direct), "deleting the alias broke the key it pointed at"

    kms.create_alias(AliasName=alias, TargetKeyId=key_arn)
    again = _accepted(data_key)
    assert again["KeyId"] == key_arn, f"the recreated alias resolved to {again['KeyId']!r}"
    assert _round_trips(kms, key_arn, again), "the data key made after recreating did not decrypt"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
