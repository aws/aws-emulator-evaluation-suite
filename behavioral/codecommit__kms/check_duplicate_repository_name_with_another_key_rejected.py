"""duplicate-repository-name-with-another-key-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "duplicate-repository-name-with-another-key-rejected"
GROUP = "encryption"
SERVICES = ["codecommit", "kms"]

_TAG = "duplicate-repository-name-with-another-key-rejected"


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


def _symmetric_key(ctx, kms, label: str) -> str:
    """A tagged ENCRYPT_DECRYPT key; its deletion is scheduled at cleanup."""
    arn = kms.create_key(
        Description=f"sim2real-repository-key {label}",
        Tags=[{"TagKey": "sim2real", "TagValue": _TAG}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(
        _guarded(lambda a=arn: kms.schedule_key_deletion(KeyId=a, PendingWindowInDays=7),
                 "NotFoundException")
    )
    pattern = rf"arn:aws[\w-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/[0-9a-f-]{{36}}"
    assert re.fullmatch(pattern, arn), f"CreateKey returned an ARN of unexpected form: {arn!r}"
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A second CreateRepository with a taken name is refused even with another key, and leaves
    the first repository bound to its own key; once that repository is deleted the name is free.

    Reference: https://docs.aws.amazon.com/codecommit/latest/userguide/how-to-create-repository.html
    """
    cc = ctx.client("codecommit")
    kms = ctx.client("kms")
    name = ctx.unique_name("repo-dup-name-")
    sibling = ctx.unique_name("repo-second-key-")

    first_key = _symmetric_key(ctx, kms, "first")
    second_key = _symmetric_key(ctx, kms, "second")

    ctx.on_cleanup(lambda: _drop_repository(cc, name))
    first = cc.create_repository(
        repositoryName=name, kmsKeyId=first_key, tags={"sim2real": _TAG}
    )["repositoryMetadata"]
    assert first["kmsKeyId"] == first_key, f"first repository kmsKeyId {first['kmsKeyId']!r}"
    first_id = first["repositoryId"]
    assert re.fullmatch(r"[0-9a-f-]{36}", first_id), f"repositoryId {first_id!r} is not a UUID"

    got = _refusal(lambda: cc.create_repository(
        repositoryName=name, kmsKeyId=second_key, tags={"sim2real": _TAG}))
    want = ("RepositoryNameExistsException", f"Repository named {name} already exists")
    assert got == want, f"a second CreateRepository of {name!r} answered {got!r}, expected {want!r}"

    still = cc.get_repository(repositoryName=name)["repositoryMetadata"]
    assert (still["repositoryId"], still["kmsKeyId"]) == (first_id, first_key), (
        f"after the refused create the repository is {still['repositoryId']!r} with key "
        f"{still['kmsKeyId']!r}; expected the first repository and its key unchanged"
    )

    # The second key is usable on its own: a fresh name with it is accepted.
    ctx.on_cleanup(lambda: _drop_repository(cc, sibling))
    sib = cc.create_repository(
        repositoryName=sibling, kmsKeyId=second_key, tags={"sim2real": _TAG}
    )["repositoryMetadata"]
    assert re.fullmatch(r"[0-9a-f-]{36}", sib["repositoryId"]), (
        f"sibling repositoryId {sib['repositoryId']!r} is not a UUID"
    )
    assert sib["kmsKeyId"] == second_key, f"sibling repository kmsKeyId {sib['kmsKeyId']!r}"

    _drop_repository(cc, name)
    again = cc.create_repository(
        repositoryName=name, kmsKeyId=second_key, tags={"sim2real": _TAG}
    )["repositoryMetadata"]
    assert re.fullmatch(r"[0-9a-f-]{36}", again["repositoryId"]), (
        f"re-created repositoryId {again['repositoryId']!r} is not a UUID"
    )
    assert again["repositoryId"] != first_id, (
        "re-creating the freed name returned the deleted repository's id"
    )
    read = cc.get_repository(repositoryName=name)["repositoryMetadata"]
    assert (read["repositoryId"], read["kmsKeyId"]) == (again["repositoryId"], second_key), (
        f"the re-created repository reads back as {read['repositoryId']!r} with key "
        f"{read['kmsKeyId']!r}, expected the new id and the second key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
