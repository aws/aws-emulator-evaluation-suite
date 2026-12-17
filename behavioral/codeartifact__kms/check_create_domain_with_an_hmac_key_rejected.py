"""create-domain-with-an-hmac-key-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-domain-with-an-hmac-key-rejected"
GROUP = "encryption"
SERVICES = ["codeartifact", "kms"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call) -> tuple:
    """The ``(code, message)`` ``call`` is refused with; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused and returned {answer!r}")


def _new_key(ctx, kms, purpose: str, **spec) -> dict:
    """A key of ``spec``, scheduled for deletion last: its delete is registered before any domain."""
    meta = kms.create_key(Description=f"codeartifact domain key {purpose}",
                          Tags=[{"TagKey": "purpose", "TagValue": purpose}], **spec)["KeyMetadata"]
    ctx.on_cleanup(_teardown(lambda: kms.schedule_key_deletion(KeyId=meta["KeyId"], PendingWindowInDays=7),
                             "NotFoundException"))
    shape = re.fullmatch(rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/"
                         r"([0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})", meta["Arn"])
    assert shape, f"CreateKey ({purpose}) returned an Arn of unexpected form {meta['Arn']!r}"
    assert meta["KeyId"] == shape.group(1), (
        f"CreateKey ({purpose}) returned KeyId {meta['KeyId']!r}, not the key id its Arn ends in")
    return meta


def _grants(kms, key_id: str) -> list:
    """Every grant ``ListGrants`` reports on ``key_id``."""
    return [g for page in kms.get_paginator("list_grants").paginate(KeyId=key_id) for g in page["Grants"]]


def _remove_domain_and_wait(ca, name: str) -> None:
    """Delete the domain and wait until it no longer describes, so no key goes away under it."""
    _teardown(lambda: ca.delete_domain(domain=name), "ResourceNotFoundException")()
    deadline = time.monotonic() + 40.0
    while True:
        try:
            ca.describe_domain(domain=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"domain {name} still describes 40s after DeleteDomain")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDomain refuses an HMAC key, symmetric but not an encryption key, with ValidationException:
    no domain exists and the key holds no grant; the same name on a symmetric encryption key is created
    and that key then holds the domain's one grant.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/domain-overview.html
    """
    kms = ctx.client("kms")
    ca = ctx.client("codeartifact")

    mac = _new_key(ctx, kms, "hmac-refused", KeySpec="HMAC_256", KeyUsage="GENERATE_VERIFY_MAC")
    assert (mac["KeySpec"], mac["KeyUsage"]) == ("HMAC_256", "GENERATE_VERIFY_MAC"), (
        f"the MAC key was created as {(mac['KeySpec'], mac['KeyUsage'])!r}")
    enc = _new_key(ctx, kms, "hmac-control")
    assert (enc["KeySpec"], enc["KeyUsage"]) == ("SYMMETRIC_DEFAULT", "ENCRYPT_DECRYPT"), (
        f"the control key was created as {(enc['KeySpec'], enc['KeyUsage'])!r}")

    name = ctx.unique_name("ca-hmac-").lower()
    ctx.on_cleanup(lambda: _remove_domain_and_wait(ca, name))
    labels = [{"key": "purpose", "value": "hmac-key"}]

    refusal = _refused(lambda: ca.create_domain(domain=name, encryptionKey=mac["Arn"], tags=labels))
    assert refusal == ("ValidationException", "KMS key type not supported. The key must be symmetric"), (
        f"CreateDomain on an HMAC_256 key answered {refusal!r}")

    missing = _refused(lambda: ca.describe_domain(domain=name))
    assert missing == (
        "ResourceNotFoundException",
        f"Domain not found. Domain '{name}' owned by account '{ctx.account}' does not exist.",
    ), f"after the refused create, DescribeDomain answered {missing!r}"
    grants = _grants(kms, mac["KeyId"])
    assert grants == [], f"the refused HMAC key holds grants {grants!r}"

    made = ca.create_domain(domain=name, encryptionKey=enc["Arn"], tags=labels)["domain"]
    assert (made["name"], made["status"], made["encryptionKey"]) == (name, "Active", enc["Arn"]), (
        f"the control create returned {made!r}")
    deadline = time.monotonic() + 60.0
    while True:
        listed = {d["name"]: d.get("encryptionKey")
                  for page in ca.get_paginator("list_domains").paginate() for d in page["domains"]}
        if name in listed or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert listed.get(name) == enc["Arn"], (
        f"ListDomains shows {name!r} keyed {listed.get(name)!r}, expected {enc['Arn']!r}")
    deadline = time.monotonic() + 60.0
    while True:
        held = _grants(kms, enc["KeyId"])
        if held or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert len(held) == 1, f"the control domain's key holds {len(held)} grant(s), expected one: {held!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
