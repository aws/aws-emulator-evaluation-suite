"""aws-managed-secretsmanager-key-policy-restricts-use-to-the-service."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'aws-managed-secretsmanager-key-policy-restricts-use-to-the-service'
GROUP = 'encryption'
SERVICES = ['kms', 'secretsmanager']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _secret(ctx, sm, name, **kwargs):
    """Create a secret and register its force-delete."""
    resp = sm.create_secret(Name=name, **kwargs)
    ctx.on_cleanup(_teardown(
        lambda arn=resp["ARN"]: sm.delete_secret(SecretId=arn, ForceDeleteWithoutRecovery=True),
        "ResourceNotFoundException",
    ))
    return resp


@tags("axis:happy-path", "cap:c2", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """The aws/secretsmanager key Secrets Manager uses by default is AWS managed and its key policy
    allows cryptographic use only via secretsmanager.<region>.amazonaws.com for the account's callers.

    Reference: https://docs.aws.amazon.com/secretsmanager/latest/userguide/security-encryption.html
    """
    sm, kms = ctx.client("secretsmanager"), ctx.client("kms")
    _secret(ctx, sm, ctx.unique_name("sim2real-behav-mgdkey-"), SecretString="v")
    meta = kms.describe_key(KeyId="alias/aws/secretsmanager")["KeyMetadata"]
    assert meta["KeyManager"] == "AWS", f"the default key must be AWS managed, got {meta['KeyManager']!r}"
    policy = json.loads(kms.get_key_policy(KeyId=meta["KeyId"], PolicyName="default")["Policy"])
    statements = policy.get("Statement", [])
    via = f"secretsmanager.{ctx.region}.amazonaws.com"
    crypto = [s for s in statements if s.get("Effect") == "Allow" and any(
        a in json.dumps(s.get("Action")) for a in ("kms:Decrypt", "kms:*"))]
    assert crypto, f"no statement grants kms:Decrypt: {policy!r}"
    for s in crypto:
        cond = json.dumps(s.get("Condition", {}))
        assert via in cond and "kms:ViaService" in cond, (
            f"a statement granting Decrypt is not limited to kms:ViaService {via}: {s!r}"
        )
        assert ctx.account in cond and "kms:CallerAccount" in cond, (
            f"a statement granting Decrypt is not limited to kms:CallerAccount {ctx.account}: {s!r}"
        )
    unrestricted = [s for s in statements if s.get("Effect") == "Allow" and "kms:*" in json.dumps(s.get("Action"))]
    assert not unrestricted, f"the managed key policy grants kms:* directly: {unrestricted!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
