"""create-domain-naming-a-key-that-does-not-exist-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-domain-naming-a-key-that-does-not-exist-rejected"
GROUP = "encryption"
SERVICES = ["codeartifact", "kms"]
_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _gone_ok(undo, *missing: str):
    """Wrap ``undo`` for cleanup: only the named not-found codes count as already deleted."""

    def call() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _answer(call) -> tuple:
    """``(code, message)`` of the ClientError ``call`` raises; a success fails loudly."""
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {out!r}")


def _schedule_removal(kms, key_id: str) -> None:
    """Schedule the key's deletion at 7 days; an already-pending key is accepted once read back."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] == "PendingDeletion":
                return
        raise


def _check_key_shape(ctx, meta: dict) -> None:
    """The created key's id is a UUID and its ARN names this account, Region and that id."""
    assert re.fullmatch(_UUID, meta["KeyId"]), (
        f"CreateKey gave a KeyId of {len(meta['KeyId'])} chars, not a UUID"
    )
    arn = rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{re.escape(ctx.account)}:key/{_UUID}"
    assert re.fullmatch(arn, meta["Arn"]) and meta["Arn"].endswith(meta["KeyId"]), (
        "CreateKey gave an Arn not of the form arn:<partition>:kms:<region>:<account>:key/<KeyId>"
    )


def _remove_domain(ca, domain: str, budget_s: float = 90.0) -> None:
    """Delete the domain and read DescribeDomain until it reports the domain missing."""
    _gone_ok(lambda: ca.delete_domain(domain=domain), "ResourceNotFoundException")()
    stop = time.monotonic() + budget_s
    while True:
        try:
            ca.describe_domain(domain=domain)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"domain {domain} still answers DescribeDomain after {budget_s}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDomain refuses a well-formed key ARN in the caller's account and Region that names no
    key with ValidationException and creates no domain; the same name on a real key is accepted.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/domain-create.html
    """
    ca = ctx.client("codeartifact")
    kms = ctx.client("kms")
    domain = ctx.unique_name("sim2real-xsvc-nokey-").lower()

    real = kms.create_key(
        Description="sim2real-xsvc key a codeartifact domain is created on",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda: _schedule_removal(kms, real["KeyId"]))
    _check_key_shape(ctx, real)

    # Same partition, Region and account as the real key, under a key id derived from this run.
    absent_id = str(uuid.uuid5(uuid.NAMESPACE_URL, domain))
    absent_arn = real["Arn"].rsplit("/", 1)[0] + "/" + absent_id
    probe = _answer(lambda: kms.describe_key(KeyId=absent_arn))
    assert probe == ("NotFoundException", f"Key '{absent_arn}' does not exist"), (
        f"DescribeKey on the unused key ARN answered {probe!r}"
    )

    ctx.on_cleanup(lambda: _remove_domain(ca, domain))
    got = _answer(lambda: ca.create_domain(
        domain=domain, encryptionKey=absent_arn, tags=[{"key": "sim2real", "value": CHECK}]))
    assert got == ("ValidationException", f"KMS key not found: {absent_arn}"), (
        f"CreateDomain on a missing key answered {got!r}"
    )
    missing = _answer(lambda: ca.describe_domain(domain=domain))
    assert missing == (
        "ResourceNotFoundException",
        f"Domain not found. Domain '{domain}' owned by account '{ctx.account}' does not exist.",
    ), f"DescribeDomain after the refusal answered {missing!r}"

    made = ca.create_domain(
        domain=domain, encryptionKey=real["Arn"], tags=[{"key": "sim2real", "value": CHECK}]
    )["domain"]
    assert (made["name"], made["status"], made["encryptionKey"]) == (domain, "Active", real["Arn"]), (
        f"the control CreateDomain gave {(made['name'], made['status'], made['encryptionKey'])!r}"
    )
    read = ca.describe_domain(domain=domain)["domain"]["encryptionKey"]
    assert read == real["Arn"], f"DescribeDomain reports encryptionKey {read!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
