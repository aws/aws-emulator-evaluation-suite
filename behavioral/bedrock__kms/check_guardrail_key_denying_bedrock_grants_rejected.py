"""guardrail-key-denying-bedrock-grants-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "guardrail-key-denying-bedrock-grants-rejected"
GROUP = "permission-chain"
SERVICES = ["bedrock", "kms"]


def _key_policy(account, deny_bedrock_grants):
    """The key policy: the account administers the key; optionally no grant may be made via Bedrock."""
    statements = [{
        "Sid": "AccountAdministers",
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
        "Action": "kms:*",
        "Resource": "*",
    }]
    if deny_bedrock_grants:
        statements.append({
            "Sid": "NoGrantsThroughBedrock",
            "Effect": "Deny",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
            "Action": "kms:CreateGrant",
            "Resource": "*",
            "Condition": {"StringLike": {"kms:ViaService": "bedrock.*.amazonaws.com"}},
        })
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def _schedule_key_deletion(kms, key_id):
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _wait_guardrail_gone(bedrock, guardrail_id, budget_s):
    """Poll GetGuardrail until ResourceNotFoundException; raise naming the last status on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            status = bedrock.get_guardrail(guardrailIdentifier=guardrail_id).get("status")
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(
                f"GetGuardrail still answers status {status!r} {budget_s:.0f}s after DeleteGuardrail"
            )
        time.sleep(2.0)


def _delete_guardrail(bedrock, guardrail_id):
    """Delete the guardrail and wait until it no longer reads, so the key outlives it."""
    try:
        bedrock.delete_guardrail(guardrailIdentifier=guardrail_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait_guardrail_gone(bedrock, guardrail_id, 60)


def _guardrail_names(bedrock):
    pages = bedrock.get_paginator("list_guardrails").paginate()
    return {g["name"] for page in pages for g in page["guardrails"]}


def _grants(kms, key_id):
    pages = kms.get_paginator("list_grants").paginate(KeyId=key_id)
    return [g for page in pages for g in page["Grants"]]


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A key whose policy denies grants made through Bedrock is refused for a guardrail, which is
    never created and leaves the key grant-free; once the deny is lifted the same request succeeds.

    Reference: https://docs.aws.amazon.com/bedrock/latest/userguide/guardrails-permissions-kms.html
    """
    bedrock = ctx.client("bedrock")
    kms = ctx.client("kms")

    key_id = kms.create_key(
        Description="sim2real guardrail key", KeySpec="SYMMETRIC_DEFAULT", KeyUsage="ENCRYPT_DECRYPT",
        Policy=_key_policy(ctx.account, deny_bedrock_grants=True),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["KeyId"]
    ctx.on_cleanup(lambda k=key_id: _schedule_key_deletion(kms, k))
    key_arn = kms.describe_key(KeyId=key_id)["KeyMetadata"]["Arn"]

    name = ctx.unique_name("sim2real-xsvc-grkey-")

    def create():
        return bedrock.create_guardrail(
            name=name,
            blockedInputMessaging="This input is not allowed.",
            blockedOutputsMessaging="This answer is not allowed.",
            wordPolicyConfig={"wordsConfig": [{"text": "forbidden-phrase"}]},
            kmsKeyId=key_arn,
            tags=[{"key": "sim2real", "value": CHECK}],
        )

    try:
        accepted = create()
    except ClientError as exc:
        got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(lambda g=accepted["guardrailId"]: _delete_guardrail(bedrock, g))
        raise AssertionError("a guardrail was created with a key that denies grants through Bedrock")
    expected = ("AccessDeniedException", "You don't have sufficient permissions for this KMS key.")
    assert got == expected, f"CreateGuardrail with the grant-denying key answered {got!r}, expected {expected!r}"

    assert name not in _guardrail_names(bedrock), "the refused guardrail is listed by ListGuardrails"
    stray = _grants(kms, key_id)
    assert stray == [], f"the refused request left {len(stray)} grant(s) on the key"

    kms.put_key_policy(KeyId=key_id, PolicyName="default",
                       Policy=_key_policy(ctx.account, deny_bedrock_grants=False))
    # A key policy change is eventually consistent; retry the first use, bounded with backoff.
    pause = 2.0
    for attempt in range(8):
        try:
            created = create()
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != expected[0] or attempt == 7:
                raise
            time.sleep(pause)
            pause = min(pause * 1.6, 15.0)
    guardrail_id = created["guardrailId"]
    ctx.on_cleanup(lambda g=guardrail_id: _delete_guardrail(bedrock, g))

    read = bedrock.get_guardrail(guardrailIdentifier=guardrail_id)
    assert read["kmsKeyArn"] == key_arn, "GetGuardrail does not report the key the guardrail was created with"
    principal = f"bedrock.{ctx.region}.amazonaws.com"
    grants = _grants(kms, key_id)
    grantees = {g["GranteePrincipal"] for g in grants}
    assert grantees == {principal}, f"grants on the key go to {sorted(grantees)!r}, expected {principal!r}"
    scoped = {g["Constraints"]["EncryptionContextSubset"]["aws:bedrock:guardrail-id"]
              for g in grants if g.get("Constraints")}
    assert scoped == {guardrail_id}, (
        f"{len(scoped)} distinct guardrail id(s) constrain the key's grants, expected only the new guardrail"
    )
    assert len(grants) > len([g for g in grants if g.get("Constraints")]), (
        "every grant is constrained to the guardrail; expected one unconstrained grant for Bedrock itself"
    )

    bedrock.delete_guardrail(guardrailIdentifier=guardrail_id)
    deadline = time.monotonic() + 90
    left = _grants(kms, key_id)
    while left:
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(left)} Bedrock grant(s) remain on the key 90s after DeleteGuardrail")
        time.sleep(2.0)
        left = _grants(kms, key_id)
    _wait_guardrail_gone(bedrock, guardrail_id, 60)

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
