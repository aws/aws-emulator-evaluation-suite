"""create-domain-sign-verify-key-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-domain-sign-verify-key-rejected"
GROUP = "encryption"
SERVICES = ["connecthealth", "kms"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_DOMAIN_ID = r"(hai-|dom-)[a-z0-9]{16,21}"


def _teardown(undo, *not_found: str):
    """Cleanup wrapper: the named not-found codes mean done, anything else propagates."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _denied(fn) -> tuple[str, str]:
    try:
        response = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to fail and returned {response!r}")


def _gone(ch, domain_id: str) -> None:
    """Delete a domain and confirm GetDomain stops finding it."""
    ch.delete_domain(domainId=domain_id)
    end = time.monotonic() + 120.0
    while time.monotonic() < end:
        try:
            ch.get_domain(domainId=domain_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(2.0)
    raise AssertionError(f"domain {domain_id!r} still exists 120 s after DeleteDomain")


def _new_key(ctx, kms, label: str, **spec) -> str:
    arn = kms.create_key(
        Description=ctx.unique_name(f"sim2real-xsvc-{label}-"),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
        **spec,
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(_teardown(
        lambda a=arn: kms.schedule_key_deletion(KeyId=a, PendingWindowInDays=7), "NotFoundException"
    ))
    shape = rf"arn:[^:]+:kms:{re.escape(ctx.region)}:{ctx.account}:key/{_UUID}"
    assert re.fullmatch(shape, arn), f"CreateKey returned a malformed {label} key ARN"
    return arn


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDomain refuses an enabled asymmetric signing key, which cannot encrypt, and creates
    no domain; the same request with a symmetric encryption key creates a domain under it.
    """
    ch = ctx.client("connecthealth")
    kms = ctx.client("kms")

    signing = _new_key(ctx, kms, "skey", KeySpec="ECC_NIST_P256", KeyUsage="SIGN_VERIFY")
    symmetric = _new_key(ctx, kms, "ekey")
    for arn, usage in ((signing, "SIGN_VERIFY"), (symmetric, "ENCRYPT_DECRYPT")):
        meta = kms.describe_key(KeyId=arn)["KeyMetadata"]
        assert (meta["KeyState"], meta["KeyUsage"]) == ("Enabled", usage), (
            f"key reads {meta['KeyState']!r}/{meta['KeyUsage']!r}, expected Enabled/{usage}"
        )

    name = ctx.unique_name("sim2real-xsvc-sdom-")
    domains: list[str] = []
    ctx.on_cleanup(lambda: [_teardown(lambda d=d: _gone(ch, d), "ResourceNotFoundException")()
                            for d in domains])

    def _create(key_arn: str) -> dict:
        out = ch.create_domain(name=name, kmsKeyArn=key_arn, tags={"sim2real": CHECK})
        domains.append(out["domainId"])
        return out

    code, message = _denied(lambda: _create(signing))
    assert code == "ValidationException", f"a signing key was refused with {code!r}: {message!r}"
    expected = f"KMS key '{signing}' does not support ENCRYPT_DECRYPT operations"
    assert message == expected, f"message {message!r}, expected {expected!r}"

    holders = [
        d["domainId"]
        for page in ch.get_paginator("list_domains").paginate()
        for d in page["domains"]
        if d.get("name") == name
    ]
    assert holders == [], f"the refused request left {len(holders)} domain(s) named {name!r}"

    made = _create(symmetric)
    domain_id = made["domainId"]
    assert re.fullmatch(_DOMAIN_ID, domain_id), f"domainId {domain_id!r} is off the model's pattern"
    got = ch.get_domain(domainId=domain_id)
    assert got["status"] == "ACTIVE", f"the control domain reads {got['status']!r}"
    assert got.get("encryptionContext") == {
        "encryptionType": "CUSTOMER_MANAGED_KEY", "kmsKeyArn": symmetric,
    }, f"the control domain's encryptionContext is {got.get('encryptionContext')!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
