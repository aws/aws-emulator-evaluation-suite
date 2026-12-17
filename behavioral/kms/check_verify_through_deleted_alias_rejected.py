"""verify-through-deleted-alias-rejected."""
from __future__ import annotations

import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verify-through-deleted-alias-rejected"
GROUP = "alias-resolution"
SERVICES = ["kms"]

_MESSAGE = b"order 4471 shipped to the north warehouse"
_ALGORITHM = "ECDSA_SHA_256"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises; only ``not_found`` means gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[int, str, str]:
    """(HTTP status, code, message) of the error ``fn`` raises; a success raises instead."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err.get("Message", "")
    raise AssertionError(
        f"the call was expected to be refused, but it answered SignatureValid={got.get('SignatureValid')!r}"
    )


def _alias_names(kms, key_id: str) -> set[str]:
    """Every alias name ListAliases reports for ``key_id``, across all pages."""
    pages = kms.get_paginator("list_aliases").paginate(KeyId=key_id)
    return {a["AliasName"] for page in pages for a in page["Aliases"]}


def _until(read, done, what: str):
    """Re-read until ``done(value)`` holds, ten reads at most with backoff from 1 s."""
    pause = 1.0
    value = None
    for _ in range(10):
        value = read()
        if done(value):
            return value
        time.sleep(pause)
        pause = min(pause * 2, 2.0)
    raise AssertionError(f"{what} did not happen within ten reads; last read {value!r}")


def _verify_call(kms, key: str, signature: bytes):
    return lambda: kms.verify(
        KeyId=key, Message=_MESSAGE, MessageType="RAW",
        Signature=signature, SigningAlgorithm=_ALGORITHM,
    )


def _verify_outcome(kms, key: str, signature: bytes):
    """Verify's answer for ``key``: True/False for SignatureValid, else (status, code, message)."""
    try:
        return _verify_call(kms, key, signature)()["SignatureValid"]
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err["Code"], err.get("Message", "")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:data-plane",
      "plane:data", "dp:api")
def run(ctx) -> None:
    """Verify through an alias is refused with NotFoundException once the alias is deleted, as for a
    key id no key carries, while the key's own ARN still verifies the signature; recreating the
    alias on the same key makes Verify through it report the signature valid again.
    """
    kms = ctx.client("kms")
    name = ctx.unique_name("sim2real-behav-kms-vda-")
    alias = f"alias/{name}"
    alias_arn = f"arn:aws:kms:{ctx.region}:{ctx.account}:{alias}"

    meta = kms.create_key(
        Description=name, KeyUsage="SIGN_VERIFY", KeySpec="ECC_NIST_P256",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    key_id, key_arn = meta["KeyId"], meta["Arn"]
    ctx.on_cleanup(_teardown(
        lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7), "NotFoundException"
    ))
    assert key_arn == f"arn:aws:kms:{ctx.region}:{ctx.account}:key/{key_id}", (
        f"CreateKey returned an ARN of {len(key_arn)} chars that does not end in its own key id"
    )

    kms.create_alias(AliasName=alias, TargetKeyId=key_id)
    ctx.on_cleanup(_teardown(lambda: kms.delete_alias(AliasName=alias), "NotFoundException"))

    signed = kms.sign(KeyId=key_id, Message=_MESSAGE, MessageType="RAW", SigningAlgorithm=_ALGORITHM)
    assert signed["KeyId"] == key_arn, "Sign reported a different key than the one named"
    signature = signed["Signature"]

    # Control: the alias resolves to the signing key, and Verify through it accepts the signature.
    through_alias = _until(
        lambda: _verify_outcome(kms, alias, signature), lambda v: v is True,
        "Verify through the new alias reporting the signature valid",
    )
    assert through_alias is True, f"Verify through the alias answered {through_alias!r}"

    kms.delete_alias(AliasName=alias)
    remaining = _until(
        lambda: _alias_names(kms, key_id), lambda names: alias not in names,
        "ListAliases dropping the deleted alias",
    )
    assert alias not in remaining, f"ListAliases still lists the deleted alias among {len(remaining)}"

    # The deleted alias no longer resolves: Verify through it is refused as not found.
    refused = _until(
        lambda: _verify_outcome(kms, alias, signature), lambda v: v is not True,
        "Verify through the deleted alias being refused",
    )
    want = (400, "NotFoundException", f"Alias {alias_arn} is not found.")
    assert refused == want, f"Verify through the deleted alias answered {refused!r}, not {want!r}"
    by_alias_arn = _refusal(_verify_call(kms, alias_arn, signature))
    assert by_alias_arn == want, (
        f"Verify through the deleted alias ARN answered {by_alias_arn!r}, not {want!r}"
    )

    # A well-formed key id that no key carries is refused the same way, naming the key ARN.
    missing = str(uuid.uuid4())
    no_key = _refusal(_verify_call(kms, missing, signature))
    want_key = (
        400, "NotFoundException",
        f"Key 'arn:aws:kms:{ctx.region}:{ctx.account}:key/{missing}' does not exist",
    )
    assert no_key == want_key, f"Verify naming a missing key id answered {no_key!r}, not {want_key!r}"

    # The key itself is untouched: its ARN still verifies the same signature.
    by_arn = kms.verify(
        KeyId=key_arn, Message=_MESSAGE, MessageType="RAW",
        Signature=signature, SigningAlgorithm=_ALGORITHM,
    )
    assert by_arn["SignatureValid"] is True, "the key ARN no longer verified its own signature"
    assert by_arn["KeyId"] == key_arn, "Verify by key ARN reported a different key"

    # Restore: the same alias name on the same key verifies again.
    kms.create_alias(AliasName=alias, TargetKeyId=key_id)
    restored = _until(
        lambda: _verify_outcome(kms, alias, signature), lambda v: v is True,
        "Verify through the recreated alias reporting the signature valid",
    )
    assert restored is True, f"Verify through the recreated alias answered {restored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
