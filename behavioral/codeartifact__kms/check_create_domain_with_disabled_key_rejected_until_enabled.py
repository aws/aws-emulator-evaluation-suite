"""create-domain-with-disabled-key-rejected-until-enabled."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-domain-with-disabled-key-rejected-until-enabled"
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


def _until(read, done, what: str, budget_s: float = 90.0):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} never held within {budget_s}s; last read {value!r}")
        time.sleep(2)


def _is_gone(ca, name: str) -> bool:
    try:
        ca.describe_domain(domain=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _drop_domain(ca, name: str) -> None:
    _teardown(lambda: ca.delete_domain(domain=name), "ResourceNotFoundException")()
    _until(lambda: _is_gone(ca, name), bool, f"domain {name} deletion")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDomain refuses a disabled customer key with ValidationException and creates nothing;
    once the key is enabled again the identical call creates the domain under that key.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/domain-create.html
    """
    kms = ctx.client("kms")
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-xsvc-off-").lower()

    meta = kms.create_key(
        Description="sim2real-xsvc codeartifact disabled key", Tags=[{"TagKey": "sim2real", "TagValue": CHECK}]
    )["KeyMetadata"]
    key_id, key_arn = meta["KeyId"], meta["Arn"]
    assert re.fullmatch(_UUID, key_id), f"CreateKey returned a KeyId of unexpected shape: {key_id!r}"
    assert re.fullmatch(rf"arn:aws[a-z-]*:kms:{ctx.region}:{ctx.account}:key/{key_id}", key_arn), (
        f"CreateKey returned an ARN of unexpected shape: {key_arn!r}"
    )
    ctx.on_cleanup(_teardown(
        lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7), "NotFoundException"))
    kms.disable_key(KeyId=key_id)
    _until(lambda: kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"], lambda s: s == "Disabled",
           "the key reaching Disabled")

    def create():
        return ca.create_domain(
            domain=domain, encryptionKey=key_arn, tags=[{"key": "sim2real", "value": CHECK}]
        )["domain"]

    ctx.on_cleanup(lambda: _drop_domain(ca, domain))
    refused = _refusal(create)
    assert refused == (
        "ValidationException", "KMS key is invalid or lacks permission to create grants."
    ), f"CreateDomain with a disabled key answered {refused!r}"
    absent = _refusal(lambda: ca.describe_domain(domain=domain))
    assert absent == (
        "ResourceNotFoundException",
        f"Domain not found. Domain '{domain}' owned by account '{ctx.account}' does not exist.",
    ), f"after the refusal DescribeDomain answered {absent!r}"
    grants = sum(len(p["Grants"]) for p in kms.get_paginator("list_grants").paginate(KeyId=key_id))
    assert grants == 0, f"the disabled key holds {grants} grant(s) after the refusal; expected none"

    kms.enable_key(KeyId=key_id)
    _until(lambda: kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"], lambda s: s == "Enabled",
           "the key reaching Enabled")
    made = create()
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:codeartifact:{ctx.region}:{ctx.account}:domain/{domain}", made["arn"]
    ), f"CreateDomain returned a domain ARN of unexpected shape: {made['arn']!r}"
    assert (made["encryptionKey"], made["status"]) == (key_arn, "Active"), (
        f"after enabling the key the domain was keyed {made['encryptionKey']!r}, status {made['status']!r}"
    )
    read = ca.describe_domain(domain=domain)["domain"]
    assert read["encryptionKey"] == key_arn, f"DescribeDomain reported {read['encryptionKey']!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
