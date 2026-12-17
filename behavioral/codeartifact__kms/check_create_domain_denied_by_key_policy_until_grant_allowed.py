"""create-domain-denied-by-key-policy-until-grant-allowed."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-domain-denied-by-key-policy-until-grant-allowed"
GROUP = "encryption"
SERVICES = ["codeartifact", "kms"]

_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_REFUSED = ("ValidationException", "KMS key does not have permission to create a grant.")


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


def _with_grant_denied(policy: dict, account: str, region: str) -> dict:
    """``policy`` plus one statement denying CreateGrant when CodeArtifact asks for it."""
    deny = {
        "Sid": "DenyGrantsRequestedThroughCodeArtifact",
        "Effect": "Deny",
        "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        "Action": "kms:CreateGrant",
        "Resource": "*",
        "Condition": {"StringEquals": {"kms:ViaService": f"codeartifact.{region}.amazonaws.com"}},
    }
    return {**policy, "Statement": [*policy["Statement"], deny]}


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A key policy denying kms:CreateGrant through CodeArtifact makes CreateDomain fail with
    ValidationException and create nothing; with the policy restored the identical call succeeds.

    Reference: https://docs.aws.amazon.com/codeartifact/latest/ug/domain-create.html
    """
    kms = ctx.client("kms")
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-xsvc-deny-").lower()

    meta = kms.create_key(
        Description="sim2real-xsvc codeartifact key policy", Tags=[{"TagKey": "sim2real", "TagValue": CHECK}]
    )["KeyMetadata"]
    key_id, key_arn = meta["KeyId"], meta["Arn"]
    assert re.fullmatch(_UUID, key_id), f"CreateKey returned a KeyId of unexpected shape: {key_id!r}"
    assert re.fullmatch(rf"arn:aws[a-z-]*:kms:{ctx.region}:{ctx.account}:key/{key_id}", key_arn), (
        f"CreateKey returned an ARN of unexpected shape: {key_arn!r}"
    )
    ctx.on_cleanup(_teardown(
        lambda: kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7), "NotFoundException"))

    original = kms.get_key_policy(KeyId=key_id, PolicyName="default")["Policy"]
    denied = _with_grant_denied(json.loads(original), ctx.account, ctx.region)
    kms.put_key_policy(KeyId=key_id, PolicyName="default", Policy=json.dumps(denied))
    stored = json.loads(kms.get_key_policy(KeyId=key_id, PolicyName="default")["Policy"])
    assert len(stored["Statement"]) == len(denied["Statement"]), (
        f"the key policy holds {len(stored['Statement'])} statements after the put, "
        f"expected {len(denied['Statement'])}"
    )

    def create():
        return ca.create_domain(
            domain=domain, encryptionKey=key_arn, tags=[{"key": "sim2real", "value": CHECK}]
        )["domain"]

    ctx.on_cleanup(lambda: _drop_domain(ca, domain))
    refused = _refusal(create)
    assert refused == _REFUSED, f"CreateDomain under the denying key policy answered {refused!r}"
    absent = _refusal(lambda: ca.describe_domain(domain=domain))
    assert absent == (
        "ResourceNotFoundException",
        f"Domain not found. Domain '{domain}' owned by account '{ctx.account}' does not exist.",
    ), f"after the refusal DescribeDomain answered {absent!r}"
    grants = sum(len(p["Grants"]) for p in kms.get_paginator("list_grants").paginate(KeyId=key_id))
    assert grants == 0, f"the key holds {grants} grant(s) after the denied create; expected none"

    kms.put_key_policy(KeyId=key_id, PolicyName="default", Policy=original)
    made = None
    for attempt in range(8):
        # A key policy change reaches every KMS host shortly after PutKeyPolicy returns.
        try:
            made = create()
            break
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            if got != _REFUSED or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert made is not None and made["encryptionKey"] == key_arn, (
        f"with the policy restored CreateDomain returned {made!r}"
    )
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:codeartifact:{ctx.region}:{ctx.account}:domain/{domain}", made["arn"]
    ), f"CreateDomain returned a domain ARN of unexpected shape: {made['arn']!r}"
    held = sum(len(p["Grants"]) for p in kms.get_paginator("list_grants").paginate(KeyId=key_id))
    assert held == 1, f"the key holds {held} grant(s) once the domain exists; expected one"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
