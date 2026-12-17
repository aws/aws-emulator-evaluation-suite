"""create-repository-with-an-asymmetric-encrypt-key-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-repository-with-an-asymmetric-encrypt-key-rejected"
GROUP = "encryption"
SERVICES = ["codecommit", "kms"]

_TAG = "create-repository-with-an-asymmetric-encrypt-key-rejected"


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code", ""), err.get("Message", "")
    raise AssertionError(f"the call was expected to be refused but succeeded: {got!r}")


def _guarded(undo, *gone: str):
    """A teardown that treats only the named not-found codes as already done."""

    def _run() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return _run


def _drop_repository(cc, name: str) -> None:
    """Delete ``name`` and wait until GetRepository no longer finds it."""
    cc.delete_repository(repositoryName=name)
    deadline = time.monotonic() + 60
    while True:
        try:
            cc.get_repository(repositoryName=name)
        except cc.exceptions.RepositoryDoesNotExistException:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"repository {name!r} still readable 60 s after delete")
        time.sleep(2)


def _new_key(ctx, kms, spec: str, usage: str) -> str:
    """Create a tagged key of ``spec``/``usage``; its deletion is scheduled at cleanup."""
    meta = kms.create_key(
        KeySpec=spec,
        KeyUsage=usage,
        Description=f"sim2real-repository-key {spec} {usage}",
        Tags=[{"TagKey": "sim2real", "TagValue": _TAG}],
    )["KeyMetadata"]
    arn = meta["Arn"]
    ctx.on_cleanup(
        _guarded(lambda a=arn: kms.schedule_key_deletion(KeyId=a, PendingWindowInDays=7),
                 "NotFoundException")
    )
    pattern = rf"arn:aws[\w-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}"
    assert re.fullmatch(pattern, arn), f"CreateKey returned an ARN of unexpected form: {arn!r}"
    assert (meta["KeySpec"], meta["KeyUsage"]) == (spec, usage), (
        f"KMS reports {meta['KeySpec']!r}/{meta['KeyUsage']!r}, requested {spec!r}/{usage!r}"
    )
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateRepository refuses an asymmetric RSA key even though its usage is ENCRYPT_DECRYPT, and
    creates nothing; the same name with a symmetric key then succeeds and binds that key.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/encryption.html
    """
    cc = ctx.client("codecommit")
    kms = ctx.client("kms")
    name = ctx.unique_name("repo-rsa-key-")

    rsa_key = _new_key(ctx, kms, "RSA_2048", "ENCRYPT_DECRYPT")
    good_key = _new_key(ctx, kms, "SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT")

    # Registered first so a target that wrongly accepts the RSA key still loses the repository.
    ctx.on_cleanup(lambda: _drop_repository(cc, name))

    got = _refusal(lambda: cc.create_repository(
        repositoryName=name, kmsKeyId=rsa_key, tags={"sim2real": _TAG}))
    want = ("EncryptionKeyInvalidUsageException", f"KMS key {rsa_key} has invalid key usage")
    assert got == want, f"CreateRepository with an RSA_2048 key answered {got!r}, expected {want!r}"

    absent = _refusal(lambda: cc.get_repository(repositoryName=name))
    want_absent = ("RepositoryDoesNotExistException", f"{name} for {ctx.account}")
    assert absent == want_absent, (
        f"after the refused create GetRepository answered {absent!r}, expected {want_absent!r}"
    )

    made = cc.create_repository(
        repositoryName=name, kmsKeyId=good_key, tags={"sim2real": _TAG}
    )["repositoryMetadata"]
    assert re.fullmatch(r"[0-9a-f-]{36}", made["repositoryId"]), (
        f"the control repository's repositoryId {made['repositoryId']!r} is not a UUID"
    )
    assert made["kmsKeyId"] == good_key, (
        f"the control repository reports kmsKeyId {made['kmsKeyId']!r}, expected the "
        f"symmetric key"
    )
    read = cc.get_repository(repositoryName=name)["repositoryMetadata"]
    assert (read["repositoryName"], read["kmsKeyId"]) == (name, good_key), (
        f"GetRepository reports {read['repositoryName']!r} with kmsKeyId {read['kmsKeyId']!r}"
    )
    assert read["repositoryId"] == made["repositoryId"], (
        f"repositoryId changed between create and read: {made['repositoryId']!r} -> "
        f"{read['repositoryId']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
