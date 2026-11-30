"""securestring-versions-written-through-a-retargeted-alias-keep-their-own-keys."""

from __future__ import annotations

import base64
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "securestring-versions-written-through-a-retargeted-alias-keep-their-own-keys"
GROUP = "parameter-store"
SERVICES = ["kms", "ssm"]

_FIRST = "sim2real-alias-before-retarget"
_SECOND = "sim2real-alias-after-retarget"
_ALIAS_WAIT_S = 60.0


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


def _gone_ok(undo, *absent_codes: str):
    """Cleanup that runs undo(); only the resource's own not-found codes count as done."""

    def _do() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in absent_codes:
                raise

    return _do


def _make_key(ctx, kms, role: str) -> str:
    arn = kms.create_key(
        Description=f"sim2real alias target {role}",
        KeyUsage="ENCRYPT_DECRYPT",
        KeySpec="SYMMETRIC_DEFAULT",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    _on_cleanup(ctx, lambda k=arn: _schedule_key_deletion(kms, KeyId=k, PendingWindowInDays=7))
    return arn


def _versions(ssm, name: str) -> dict[int, dict]:
    pages = ssm.get_paginator("get_parameter_history").paginate(Name=name, WithDecryption=False)
    return {row["Version"]: row for page in pages for row in page["Parameters"]}


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A SecureString written through a KMS alias is encrypted under the alias's key at write time:
    after the alias moves, the old version still decrypts under the first key, new ones the second.

    Reference: https://docs.aws.amazon.com/kms/latest/developerguide/alias-manage.html
    Reference: https://docs.aws.amazon.com/systems-manager/latest/userguide/secure-string-parameter-kms-encryption.html
    """
    _FAILED_TEARDOWNS.clear()
    kms = ctx.client("kms")
    ssm = ctx.client("ssm")
    first_key = _make_key(ctx, kms, "one")
    second_key = _make_key(ctx, kms, "two")

    alias = "alias/" + ctx.unique_name("sim2real-xsvc-retarget-")
    kms.create_alias(AliasName=alias, TargetKeyId=first_key)
    _on_cleanup(ctx, _gone_ok(lambda: kms.delete_alias(AliasName=alias), "NotFoundException"))

    name = "/" + ctx.unique_name("sim2real-xsvc-alias-param-")
    _on_cleanup(ctx, _gone_ok(lambda: ssm.delete_parameter(Name=name), "ParameterNotFound"))
    v1 = ssm.put_parameter(Name=name, Value=_FIRST, Type="SecureString", KeyId=alias,
                           Tags=[{"Key": "sim2real", "Value": CHECK}])
    assert v1["Version"] == 1, f"the first write must be version 1; got {v1!r}"

    kms.update_alias(AliasName=alias, TargetKeyId=second_key)
    left = ctx.time_left()
    span = _ALIAS_WAIT_S if left is None else max(2.0, min(_ALIAS_WAIT_S, left - 10.0))
    stop = time.monotonic() + span
    while kms.describe_key(KeyId=alias)["KeyMetadata"]["Arn"] != second_key:
        if time.monotonic() > stop:
            raise AssertionError(f"the alias did not resolve to the second key within {span:.0f}s")
        time.sleep(2.0)

    v2 = ssm.put_parameter(Name=name, Value=_SECOND, Type="SecureString", KeyId=alias,
                           Overwrite=True)
    assert v2["Version"] == 2, f"the overwrite must be version 2; got {v2!r}"

    history = _versions(ssm, name)
    assert sorted(history) == [1, 2], f"history must hold versions 1 and 2; got {sorted(history)!r}"
    key_ids = {v: history[v].get("KeyId") for v in (1, 2)}
    assert key_ids == {1: alias, 2: alias}, (
        f"each version must record the alias it was written with; got {key_ids!r}"
    )

    arn = ssm.get_parameter(Name=name)["Parameter"]["ARN"]
    for version, plaintext, key in ((1, _FIRST, first_key), (2, _SECOND, second_key)):
        blob = base64.b64decode(history[version]["Value"])
        opened = kms.decrypt(CiphertextBlob=blob, EncryptionContext={"PARAMETER_ARN": arn})
        assert opened["KeyId"] == key, (
            f"version {version} must be encrypted under the key the alias named when it was "
            f"written (first key: {opened['KeyId'] == first_key!r}, second key: "
            f"{opened['KeyId'] == second_key!r})"
        )
        assert opened["Plaintext"].decode() == plaintext, (
            f"version {version} decrypted to {opened['Plaintext']!r}, expected {plaintext!r}"
        )
        read = ssm.get_parameter(Name=f"{name}:{version}", WithDecryption=True)["Parameter"]
        assert read["Value"] == plaintext, (
            f"GetParameter {version} WithDecryption returned {read['Value']!r}, "
            f"expected {plaintext!r}"
        )

    # The move leaves the first key with no alias at all.
    first_aliases = [a["AliasName"] for page in kms.get_paginator("list_aliases").paginate(
        KeyId=first_key) for a in page["Aliases"]]
    assert first_aliases == [], f"the first key must have no alias left; got {first_aliases!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
