"""securestring-stays-under-its-original-key-after-the-alias-moves."""
from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "securestring-stays-under-its-original-key-after-the-alias-moves"
GROUP = "kms-alias"
SERVICES = ["kms", "ssm"]

_FIRST = "first-value-under-the-original-key"
_SECOND = "second-value-written-after-the-alias-moved"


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


def _teardown(undo, *gone):
    """A cleanup running ``undo()`` that returns only on the named not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in gone:
                return
            raise

    return run_undo


def _new_key(ctx, kms, label):
    """A symmetric key of the check's own, scheduled for deletion as the last teardown."""
    meta = kms.create_key(
        Description=f"sim2real {label}",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    _on_cleanup(ctx, 
        _teardown(
            lambda kid=meta["KeyId"]: _schedule_key_deletion(kms, KeyId=kid, PendingWindowInDays=7),
            "NotFoundException",
        )
    )
    return meta


def _alias_target(kms, alias_name, key_ids):
    """The key id the alias points at, read from ListAliases on each candidate key."""
    for kid in key_ids:
        for page in kms.get_paginator("list_aliases").paginate(KeyId=kid):
            for alias in page["Aliases"]:
                if alias["AliasName"] == alias_name:
                    return alias["TargetKeyId"]
    return None


def _ciphertext_key(ssm, kms, selector, parameter_arn):
    """The key ARN KMS reports for the stored ciphertext of ``selector`` (a name or name:version)."""
    raw = ssm.get_parameter(Name=selector, WithDecryption=False)["Parameter"]["Value"]
    out = kms.decrypt(
        CiphertextBlob=base64.b64decode(raw), EncryptionContext={"PARAMETER_ARN": parameter_arn}
    )
    return out["KeyId"], out["Plaintext"].decode()


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation",
      "dp:api", "plane:data")
def run(ctx) -> None:
    """A SecureString written through an alias stays encrypted under the key the alias named then:
    moving the alias leaves the key's id and the stored ciphertext unchanged, and only a later
    write is encrypted under the alias's new key.
    """
    _FAILED_TEARDOWNS.clear()
    kms, ssm = ctx.client("kms"), ctx.client("ssm")

    first_key = _new_key(ctx, kms, "original key behind the alias")
    second_key = _new_key(ctx, kms, "key the alias moves to")

    alias_name = "alias/" + ctx.unique_name("sim2real-xsvc-rotating-")
    kms.create_alias(AliasName=alias_name, TargetKeyId=first_key["KeyId"])
    _on_cleanup(ctx, _teardown(lambda: kms.delete_alias(AliasName=alias_name), "NotFoundException"))

    name = "/" + ctx.unique_name("sim2real-xsvc-aliased-")
    put1 = ssm.put_parameter(Name=name, Value=_FIRST, Type="SecureString", KeyId=alias_name,
                             Tags=[{"Key": "sim2real", "Value": CHECK}])
    _on_cleanup(ctx, _teardown(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))
    assert put1["Version"] == 1, f"the first write must mint version 1, got {put1!r}"
    parameter_arn = f"arn:aws:ssm:{ctx.region}:{ctx.account}:parameter{name}"

    key_before, plain_before = _ciphertext_key(ssm, kms, name, parameter_arn)
    assert key_before == first_key["Arn"], (
        f"the alias named the first key at write time, but KMS decrypted the ciphertext with "
        f"{key_before!r} (first key {first_key['Arn']!r})"
    )
    assert plain_before == _FIRST, f"the ciphertext decrypted to {plain_before!r}"

    stored_before = ssm.get_parameter(Name=name, WithDecryption=False)["Parameter"]["Value"]
    kms.update_alias(AliasName=alias_name, TargetKeyId=second_key["KeyId"])
    deadline = time.monotonic() + max(10.0, min(60.0, (ctx.time_left() or 120) - 60))
    while True:
        target = _alias_target(kms, alias_name, [first_key["KeyId"], second_key["KeyId"]])
        if target == second_key["KeyId"]:
            break
        assert time.monotonic() < deadline, (
            f"after UpdateAlias the alias still targets {target!r}, not the second key"
        )
        time.sleep(2)

    # The key itself is untouched: same id, same ARN, still enabled.
    described = kms.describe_key(KeyId=first_key["KeyId"])["KeyMetadata"]
    assert (described["KeyId"], described["Arn"], described["KeyState"]) == (
        first_key["KeyId"], first_key["Arn"], "Enabled"
    ), f"moving the alias changed the first key: {described!r}"

    decrypted = ssm.get_parameter(Name=name, WithDecryption=True)["Parameter"]
    assert (decrypted["Value"], decrypted["Version"]) == (_FIRST, 1), (
        f"the parameter must still decrypt to its first value at version 1, got "
        f"{(decrypted['Value'], decrypted['Version'])!r}"
    )
    stored_after = ssm.get_parameter(Name=name, WithDecryption=False)["Parameter"]["Value"]
    assert stored_after == stored_before, (
        "moving the alias must leave the stored ciphertext of version 1 byte-identical"
    )
    key_after, _ = _ciphertext_key(ssm, kms, name, parameter_arn)
    assert key_after == first_key["Arn"], (
        f"the stored ciphertext must stay under the first key after the alias moved, got "
        f"{key_after!r}"
    )

    put2 = ssm.put_parameter(Name=name, Value=_SECOND, Type="SecureString", KeyId=alias_name,
                             Overwrite=True)
    assert put2["Version"] == 2, f"the overwrite must mint version 2, got {put2!r}"
    key_v2, plain_v2 = _ciphertext_key(ssm, kms, f"{name}:2", parameter_arn)
    assert (key_v2, plain_v2) == (second_key["Arn"], _SECOND), (
        f"a write through the moved alias must encrypt under the second key, got "
        f"{(key_v2, plain_v2)!r}"
    )
    key_v1, plain_v1 = _ciphertext_key(ssm, kms, f"{name}:1", parameter_arn)
    assert (key_v1, plain_v1) == (first_key["Arn"], _FIRST), (
        f"version 1 must keep its ciphertext under the first key, got {(key_v1, plain_v1)!r}"
    )

    history = {}
    for page in ssm.get_paginator("get_parameter_history").paginate(Name=name, WithDecryption=True):
        for item in page["Parameters"]:
            history[item["Version"]] = item["Value"]
    assert history == {1: _FIRST, 2: _SECOND}, (
        f"both versions must decrypt through the history read, got {history!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
