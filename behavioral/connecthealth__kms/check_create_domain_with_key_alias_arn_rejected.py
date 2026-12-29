"""create-domain-with-key-alias-arn-rejected."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-domain-with-key-alias-arn-rejected"
GROUP = "validation"
SERVICES = ["connecthealth", "kms"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where any failure but the resource's own not-found raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _schedule_key_deletion(kms, key_id: str) -> None:
    """Schedule the key for deletion; a key already pending deletion is accepted only on a read."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "KMSInvalidStateException":
            raise
        if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] != "PendingDeletion":
            raise


def _drop_domain(ctx, ch, domain_id: str) -> None:
    """Delete the domain and wait until GetDomain no longer finds it, so its key outlives it."""
    ch.delete_domain(domainId=domain_id)
    left = ctx.time_left()
    deadline = time.monotonic() + (240.0 if left is None else max(30.0, min(240.0, left - 30.0)))
    while True:
        try:
            ch.get_domain(domainId=domain_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"domain {domain_id!r} still readable after its delete")
        time.sleep(2.0)


def _named(ch, name: str) -> list:
    """Every listed domain carrying ``name``."""
    return [d for page in ch.get_paginator("list_domains").paginate()
            for d in page["domains"] if d["name"] == name]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDomain takes a KMS key only by its key ARN: the alias ARN of the same key is refused
    with a ValidationException and no domain appears, while the key ARN creates one naming it.

    Reference: https://docs.aws.amazon.com/connecthealth/latest/userguide/data-protection.html
    """
    ch = ctx.client("connecthealth")
    kms = ctx.client("kms")

    key_arn = kms.create_key(Description=f"sim2real {CHECK}",
                             Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: _schedule_key_deletion(kms, key_arn), "NotFoundException"))
    alias = ctx.unique_name("alias/sim2real-xsvc-domkey-")
    kms.create_alias(AliasName=alias, TargetKeyId=key_arn)
    ctx.on_cleanup(_teardown(lambda: kms.delete_alias(AliasName=alias), "NotFoundException"))
    alias_arn = f"arn:aws:kms:{ctx.region}:{ctx.account}:{alias}"
    listed = [a for page in kms.get_paginator("list_aliases").paginate(KeyId=key_arn)
              for a in page["Aliases"]]
    assert [a["AliasArn"] for a in listed] == [alias_arn], f"key aliases {listed!r}"

    refused_name = ctx.unique_name("sim2real-xsvc-domalias-")
    try:
        made = ch.create_domain(name=refused_name, kmsKeyArn=alias_arn, tags={"sim2real": CHECK})
    except ClientError as exc:
        code, message = exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    else:
        ctx.on_cleanup(_teardown(lambda: _drop_domain(ctx, ch, made["domainId"]),
                                 "ResourceNotFoundException"))
        raise AssertionError(f"CreateDomain accepted the alias ARN: {made['encryptionContext']!r}")
    assert code == "ValidationException", f"refusal code {code!r} ({message!r})"
    assert message == "Request validation failed", f"refusal message {message!r}"

    accepted_name = ctx.unique_name("sim2real-xsvc-domkey-")
    made = ch.create_domain(name=accepted_name, kmsKeyArn=key_arn, tags={"sim2real": CHECK})
    domain_id = made["domainId"]
    ctx.on_cleanup(_teardown(lambda: _drop_domain(ctx, ch, domain_id), "ResourceNotFoundException"))
    want = {"encryptionType": "CUSTOMER_MANAGED_KEY", "kmsKeyArn": key_arn}
    got = ch.get_domain(domainId=domain_id)
    assert got["encryptionContext"] == want, f"GetDomain encryptionContext {got['encryptionContext']!r}"

    left = ctx.time_left()
    deadline = time.monotonic() + (60.0 if left is None else max(10.0, min(60.0, left - 60.0)))
    while True:
        seen = _named(ch, accepted_name)
        if seen or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert [d["domainId"] for d in seen] == [domain_id], f"ListDomains for the key ARN shows {seen!r}"
    assert _named(ch, refused_name) == [], "a domain exists for the refused alias ARN"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
