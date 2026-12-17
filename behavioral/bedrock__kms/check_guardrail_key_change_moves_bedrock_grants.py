"""guardrail-key-change-moves-bedrock-grants."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "guardrail-key-change-moves-bedrock-grants"
GROUP = "side-effect"
SERVICES = ["bedrock", "kms"]


def _new_key(ctx, kms, label):
    """A symmetric key under the default key policy, scheduled for deletion at teardown."""
    meta = kms.create_key(
        Description=f"sim2real guardrail {label} key",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]

    def schedule(k=meta["KeyId"]):
        try:
            kms.schedule_key_deletion(KeyId=k, PendingWindowInDays=7)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NotFoundException":
                raise

    ctx.on_cleanup(schedule)
    return meta["KeyId"], meta["Arn"]


def _drop_guardrail(bedrock, guardrail_id):
    """Delete the guardrail and wait until it no longer reads, so its keys outlive it."""
    try:
        bedrock.delete_guardrail(guardrailIdentifier=guardrail_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 45
    while True:
        try:
            bedrock.get_guardrail(guardrailIdentifier=guardrail_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("guardrail still readable 45s after its delete")
        time.sleep(2.0)


def _guardrail_grants(kms, key_id, guardrail_id):
    """Grants on the key whose encryption-context constraint names this guardrail."""
    pages = kms.get_paginator("list_grants").paginate(KeyId=key_id)
    return [g for page in pages for g in page["Grants"]
            if (g.get("Constraints") or {}).get("EncryptionContextSubset", {})
            .get("aws:bedrock:guardrail-id") == guardrail_id]


def _all_grants(kms, key_id):
    pages = kms.get_paginator("list_grants").paginate(KeyId=key_id)
    return [g for page in pages for g in page["Grants"]]


def _until(read, done, *, budget_s, what):
    """Read until ``done`` holds for the answer; raise naming the last answer's size on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached within {budget_s:.0f}s; last read held {len(last)} item(s)")
        time.sleep(2.0)


@tags("axis:happy-path", "cap:c3", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Moving a guardrail to another customer key gives Bedrock grants on the new key scoped to that
    guardrail and retires every grant it held on the old key, which KMS itself reports.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-permissions-kms.html
    """
    bedrock = ctx.client("bedrock")
    kms = ctx.client("kms")
    principal = f"bedrock.{ctx.region}.amazonaws.com"

    first_id, first_arn = _new_key(ctx, kms, "first")
    second_id, second_arn = _new_key(ctx, kms, "second")
    config = {
        "name": ctx.unique_name("sim2real-xsvc-grmove-"),
        "blockedInputMessaging": "This input is not allowed.",
        "blockedOutputsMessaging": "This answer is not allowed.",
        "contentPolicyConfig": {"filtersConfig": [
            {"type": "HATE", "inputStrength": "HIGH", "outputStrength": "HIGH"},
        ]},
    }
    guardrail_id = bedrock.create_guardrail(
        **config, kmsKeyId=first_arn, tags=[{"key": "sim2real", "value": CHECK}],
    )["guardrailId"]
    ctx.on_cleanup(lambda g=guardrail_id: _drop_guardrail(bedrock, g))

    on_first = _until(lambda: _guardrail_grants(kms, first_id, guardrail_id), bool,
                      budget_s=60, what="a guardrail-scoped grant on the first key")
    assert {g["GranteePrincipal"] for g in on_first} == {principal}, (
        f"first key's guardrail grants go to {sorted({g['GranteePrincipal'] for g in on_first})!r}"
    )
    assert _all_grants(kms, second_id) == [], "the second key holds grants before any guardrail uses it"

    bedrock.update_guardrail(guardrailIdentifier=guardrail_id, **config, kmsKeyId=second_arn)

    read = bedrock.get_guardrail(guardrailIdentifier=guardrail_id)
    assert read["kmsKeyArn"] == second_arn, "GetGuardrail does not report the key the update named"
    # Grants may appear one at a time: wait until the new key holds at least what the old one held.
    on_second = _until(lambda: _guardrail_grants(kms, second_id, guardrail_id),
                       lambda grants: len(grants) >= len(on_first),
                       budget_s=60, what=f"{len(on_first)} guardrail-scoped grant(s) on the second key")
    grantees = {g["GranteePrincipal"] for g in on_second}
    assert grantees == {principal}, f"second key's guardrail grants go to {sorted(grantees)!r}"
    left = _until(lambda: _all_grants(kms, first_id), lambda grants: grants == [],
                  budget_s=90, what="every grant retired from the first key")
    assert left == [], f"{len(left)} grant(s) remain on the key the guardrail left"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
