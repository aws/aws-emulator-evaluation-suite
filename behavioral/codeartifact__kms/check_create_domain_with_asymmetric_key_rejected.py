"""create-domain-with-asymmetric-key-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-domain-with-asymmetric-key-rejected"
GROUP = "encryption"
SERVICES = ["codeartifact", "kms"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(call) -> tuple:
    """``(code, message)`` of the error ``call`` raises; an unexpected success raises too."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _drop_domain(ca, name: str, budget_s: float = 90.0) -> None:
    """Delete the domain, then poll until it no longer describes so its key outlives it."""
    _teardown(lambda: ca.delete_domain(domain=name), "ResourceNotFoundException")()
    deadline = time.monotonic() + budget_s
    while True:
        try:
            ca.describe_domain(domain=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"domain {name} still described {budget_s}s after its delete")
        time.sleep(2)


def _key(ctx, kms, **spec) -> tuple:
    meta = kms.create_key(
        Description="sim2real-xsvc codeartifact key spec", Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
        **spec,
    )["KeyMetadata"]
    key_id, key_arn = meta["KeyId"], meta["Arn"]
    assert re.fullmatch(_UUID, key_id), f"CreateKey returned a KeyId of unexpected shape: {key_id!r}"
    assert re.fullmatch(rf"arn:aws[a-z-]*:kms:{ctx.region}:{ctx.account}:key/{key_id}", key_arn), (
        f"CreateKey returned an ARN of unexpected shape: {key_arn!r}"
    )
    ctx.on_cleanup(_teardown(
        lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7), "NotFoundException"))
    return key_id, meta


def _grant_count(kms, key_id: str) -> int:
    return sum(len(p["Grants"]) for p in kms.get_paginator("list_grants").paginate(KeyId=key_id))


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDomain refuses an asymmetric KMS key with ValidationException, creating no domain and no
    grant on the key, while the same name with a symmetric key is accepted.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/domain-overview.html
    """
    kms = ctx.client("kms")
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-xsvc-asym-").lower()

    asym_id, asym = _key(ctx, kms, KeySpec="RSA_2048", KeyUsage="ENCRYPT_DECRYPT")
    assert asym["KeySpec"] == "RSA_2048", f"the asymmetric key reported KeySpec {asym['KeySpec']!r}"
    _, sym = _key(ctx, kms)
    assert sym["KeySpec"] == "SYMMETRIC_DEFAULT", f"the control key reported {sym['KeySpec']!r}"

    ctx.on_cleanup(lambda: _drop_domain(ca, domain))
    refused = _refusal(lambda: ca.create_domain(
        domain=domain, encryptionKey=asym["Arn"], tags=[{"key": "sim2real", "value": CHECK}]))
    assert refused == (
        "ValidationException", "KMS key type not supported. The key must be symmetric"
    ), f"CreateDomain with an RSA_2048 key answered {refused!r}"

    absent = _refusal(lambda: ca.describe_domain(domain=domain))
    assert absent == (
        "ResourceNotFoundException",
        f"Domain not found. Domain '{domain}' owned by account '{ctx.account}' does not exist.",
    ), f"after the refusal DescribeDomain answered {absent!r}"
    held = _grant_count(kms, asym_id)
    assert held == 0, f"the refused asymmetric key holds {held} grant(s); expected none"

    accepted = ca.create_domain(
        domain=domain, encryptionKey=sym["Arn"], tags=[{"key": "sim2real", "value": CHECK}]
    )["domain"]
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:codeartifact:{ctx.region}:{ctx.account}:domain/{domain}", accepted["arn"]
    ), f"CreateDomain returned a domain ARN of unexpected shape: {accepted['arn']!r}"
    assert (accepted["name"], accepted["encryptionKey"]) == (domain, sym["Arn"]), (
        f"the symmetric control created {accepted['name']!r} keyed {accepted['encryptionKey']!r}"
    )
    read = ca.describe_domain(domain=domain)["domain"]
    assert read["encryptionKey"] == sym["Arn"], f"DescribeDomain reported {read['encryptionKey']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
