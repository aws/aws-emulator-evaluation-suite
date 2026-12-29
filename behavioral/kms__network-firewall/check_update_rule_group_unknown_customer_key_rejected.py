"""update-rule-group-unknown-customer-key-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-rule-group-unknown-customer-key-rejected"
GROUP = "encryption"
SERVICES = ["kms", "network-firewall"]

_CONTEXT_KEY = "aws:network-firewall:resource-id"
_OWNED = {"KeyId": "AWS_OWNED_KMS_KEY", "Type": "AWS_OWNED_KMS_KEY"}
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_RULES = 'alert icmp 10.50.0.0/16 any -> 192.0.2.0/24 any (msg:"ping out"; sid:7301; rev:1;)'


def _schedule_key_deletion(kms, key_id: str) -> None:
    """Schedule the key's deletion; a key already pending deletion is accepted only after a read."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            state = kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"]
            if state == "PendingDeletion":
                return
        raise


def _delete_rule_group_and_wait(nfw, arn: str, budget_s: float = 240.0) -> None:
    """Delete the rule group, then read until it is gone so the key outlives it."""
    try:
        nfw.delete_rule_group(RuleGroupArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        try:
            nfw.describe_rule_group(RuleGroupArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"rule group still readable {budget_s}s after its delete")
        time.sleep(2)


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


def _grants_for(kms, key_id: str, resource_id: str) -> list[dict]:
    """Grants on the key whose encryption-context constraint names the given firewall resource."""
    found = []
    for page in kms.get_paginator("list_grants").paginate(KeyId=key_id):
        for grant in page["Grants"]:
            subset = (grant.get("Constraints") or {}).get("EncryptionContextSubset") or {}
            if subset.get(_CONTEXT_KEY) == resource_id:
                found.append(grant)
    return found


def _poll(read, done, what: str, budget_s: float):
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} within {budget_s}s; last read {value!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Re-encrypting a rule group with a key that does not exist is refused and leaves the rule
    group unchanged; the same update naming an existing customer key succeeds and grants it.

    Reference: https://docs.aws.amazon.com/network-firewall/latest/developerguide/kms-encryption-at-rest.html
    """
    kms = ctx.client("kms")
    nfw = ctx.client("network-firewall")
    name = ctx.unique_name("sim2real-xsvc-nfwrekey-")

    key_arn = kms.create_key(
        Description=f"{name} rule group key",
        KeySpec="SYMMETRIC_DEFAULT",
        KeyUsage="ENCRYPT_DECRYPT",
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]["Arn"]
    ctx.on_cleanup(lambda k=key_arn: _schedule_key_deletion(kms, k))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:kms:{re.escape(ctx.region)}:{ctx.account}:key/{_UUID}", key_arn
    ), "CreateKey returned a key ARN that is not a key ARN in this account and Region"
    arn_head = key_arn.split(":key/")[0]
    missing_key = f"{arn_head}:key/{uuid.uuid5(uuid.NAMESPACE_URL, name)}"

    rule_group = {"RulesSource": {"RulesString": _RULES}}
    created = nfw.create_rule_group(
        RuleGroupName=name,
        Type="STATEFUL",
        Capacity=10,
        RuleGroup=rule_group,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )
    rg_arn = created["RuleGroupResponse"]["RuleGroupArn"]
    ctx.on_cleanup(lambda a=rg_arn: _delete_rule_group_and_wait(nfw, a))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:network-firewall:{re.escape(ctx.region)}:{ctx.account}"
        rf":stateful-rulegroup/{re.escape(name)}", rg_arn,
    ), "CreateRuleGroup returned an ARN that is not this stateful rule group's"
    rg_id = created["RuleGroupResponse"]["RuleGroupId"]
    assert re.fullmatch(_UUID, rg_id), "CreateRuleGroup returned a rule group id that is not a UUID"

    before = nfw.describe_rule_group(RuleGroupArn=rg_arn)
    assert before["RuleGroupResponse"]["EncryptionConfiguration"] == _OWNED, (
        f"a rule group created without a key reads {before['RuleGroupResponse']['EncryptionConfiguration']!r}"
    )
    token = before["UpdateToken"]
    body = before["RuleGroup"]
    assert body["RulesSource"] == rule_group["RulesSource"], (
        f"the created rule group reads RulesSource {body['RulesSource']!r}"
    )

    got = _refusal(lambda: nfw.update_rule_group(
        RuleGroupArn=rg_arn,
        UpdateToken=token,
        RuleGroup=rule_group,
        EncryptionConfiguration={"Type": "CUSTOMER_KMS", "KeyId": missing_key},
    ))
    assert got == ("InvalidRequestException", "Given KMS key is misconfigured."), (
        f"re-encrypting with a key that does not exist gave {got[0]!r}: "
        f"{got[1].replace(missing_key, '<missing-key-arn>')!r}"
    )

    after = nfw.describe_rule_group(RuleGroupArn=rg_arn)
    enc = after["RuleGroupResponse"]["EncryptionConfiguration"]
    assert enc == _OWNED, f"the refused update changed encryption to {enc!r}"
    assert after["UpdateToken"] == token, "the refused update replaced the rule group's update token"
    assert after["RuleGroup"] == body, (
        f"the refused update changed the rule group body to {after['RuleGroup']!r}"
    )

    updated = nfw.update_rule_group(
        RuleGroupArn=rg_arn,
        UpdateToken=token,
        RuleGroup=rule_group,
        EncryptionConfiguration={"Type": "CUSTOMER_KMS", "KeyId": key_arn},
    )
    assert updated["UpdateToken"] != token, "the accepted update kept the old update token"
    final = nfw.describe_rule_group(RuleGroupArn=rg_arn)
    assert final["UpdateToken"] == updated["UpdateToken"], (
        "the rule group's update token differs from the one the accepted update returned"
    )
    assert final["RuleGroup"] == body, (
        f"the accepted re-encryption changed the rule group body to {final['RuleGroup']!r}"
    )
    enc = final["RuleGroupResponse"]["EncryptionConfiguration"]
    assert enc == {"KeyId": key_arn, "Type": "CUSTOMER_KMS"}, (
        f"after the accepted update the rule group reads EncryptionConfiguration {enc!r}"
    )
    _poll(lambda: _grants_for(kms, key_arn, rg_id), bool,
          "no grant scoped to the rule group appeared on the existing key", 120.0)


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
