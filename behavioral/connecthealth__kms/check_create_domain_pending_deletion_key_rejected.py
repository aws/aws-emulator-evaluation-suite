"""create-domain-pending-deletion-key-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-domain-pending-deletion-key-rejected"
GROUP = "encryption"
SERVICES = ["connecthealth", "kms"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_DOMAIN_ID = r"(hai-|dom-)[a-z0-9]{16,21}"


def _schedule_once(kms, key_arn: str) -> None:
    """Schedule the key's deletion unless a read shows it is already pending deletion."""
    try:
        state = kms.describe_key(KeyId=key_arn)["KeyMetadata"]["KeyState"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return
        raise
    if state != "PendingDeletion":
        kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7)


def _rejection(fn) -> tuple[str, str]:
    """Code and message of the refusal ``fn`` meets; raises if ``fn`` succeeds."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {got!r}")


def _delete_and_wait(ch, domain_id: str) -> None:
    """DeleteDomain, then poll GetDomain until it answers not-found."""
    try:
        ch.delete_domain(domainId=domain_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    limit = time.monotonic() + 120.0
    while True:
        try:
            ch.get_domain(domainId=domain_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > limit:
            raise AssertionError(f"domain {domain_id!r} did not go away within 120 s")
        time.sleep(2.0)


def _await_state(kms, key_arn: str, want: str) -> None:
    """Poll DescribeKey until the key reports ``want``; a key state change lands eventually."""
    stop = time.monotonic() + 60.0
    while True:
        state = kms.describe_key(KeyId=key_arn)["KeyMetadata"]["KeyState"]
        if state == want:
            return
        if time.monotonic() > stop:
            raise AssertionError(f"the key still reads {state!r}, not {want!r}, after 60 s")
        time.sleep(2.0)


def _create_when_enabled(create, key_arn: str) -> dict:
    """Retry the create while it still sees the re-enabled key as not enabled (bounded)."""
    stale = f"KMS key '{key_arn}' is not enabled"
    for attempt in range(8):
        try:
            return create()
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 7 or (err["Code"], err.get("Message")) != ("ValidationException", stale):
                raise
        time.sleep(min(2.0 ** attempt, 8.0))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c1", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDomain refuses a key pending deletion and, after CancelKeyDeletion leaves it disabled,
    still refuses it; enabling the key makes the same request create a domain under that key.
    """
    ch = ctx.client("connecthealth")
    kms = ctx.client("kms")

    key_arn = kms.create_key(
        Description=ctx.unique_name("sim2real-xsvc-pkey-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: _schedule_once(kms, k))
    key_arn_shape = rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{_UUID}"
    assert re.fullmatch(key_arn_shape, key_arn), "CreateKey returned a malformed key ARN"

    kms.schedule_key_deletion(KeyId=key_arn, PendingWindowInDays=7)
    _await_state(kms, key_arn, "PendingDeletion")

    name = ctx.unique_name("sim2real-xsvc-pdom-")
    made: list[str] = []
    ctx.on_cleanup(lambda: [_delete_and_wait(ch, d) for d in made])

    def _create() -> dict:
        out = ch.create_domain(name=name, kmsKeyArn=key_arn, tags={"sim2real": CHECK})
        made.append(out["domainId"])
        return out

    want = f"KMS key '{key_arn}' is not enabled"
    code, message = _rejection(_create)
    assert (code, message) == ("ValidationException", want), (
        f"a key pending deletion was refused with {code!r} {message!r}, expected {want!r}"
    )

    kms.cancel_key_deletion(KeyId=key_arn)
    _await_state(kms, key_arn, "Disabled")
    code, message = _rejection(_create)
    assert (code, message) == ("ValidationException", want), (
        f"the cancelled, still disabled key was refused with {code!r} {message!r}, expected {want!r}"
    )

    listed = [
        d["domainId"]
        for page in ch.get_paginator("list_domains").paginate()
        for d in page["domains"]
        if d.get("name") == name
    ]
    assert listed == [], f"{len(listed)} domain(s) named {name!r} exist after two refusals"

    kms.enable_key(KeyId=key_arn)
    _await_state(kms, key_arn, "Enabled")
    domain = _create_when_enabled(_create, key_arn)
    domain_id = domain["domainId"]
    assert re.fullmatch(_DOMAIN_ID, domain_id), f"domainId {domain_id!r} is off the model's pattern"
    read = ch.get_domain(domainId=domain_id)
    assert read["status"] == "ACTIVE", f"the domain reads {read['status']!r}"
    enc = read.get("encryptionContext")
    assert enc == {"encryptionType": "CUSTOMER_MANAGED_KEY", "kmsKeyArn": key_arn}, (
        f"GetDomain encryptionContext {enc!r} does not name the re-enabled key"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
