"""delete-policy-rejected-while-engine-key-denies-caller-until-restored."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-policy-rejected-while-engine-key-denies-caller-until-restored"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_ENGINE_CONTEXT = "kms:EncryptionContext:aws:bedrock-agentcore-policy:policy-engine-arn"
_SETTLING = ("CREATING", "UPDATING", "DELETING")


def _key_policy(account: str, *, locked_engine: str | None = None) -> str:
    """Account-administered key; with ``locked_engine`` the account may not use it for that engine."""
    root = f"arn:aws:iam::{account}:root"
    body = [{"Sid": "Administer", "Effect": "Allow", "Principal": {"AWS": root},
             "Action": "kms:*", "Resource": "*"}]
    if locked_engine:
        body.append({"Sid": "LockOneEngine", "Effect": "Deny", "Principal": {"AWS": root},
                     "Action": ["kms:Decrypt", "kms:GenerateDataKey"], "Resource": "*",
                     "Condition": {"StringEquals": {_ENGINE_CONTEXT: locked_engine}}})
    return json.dumps({"Version": "2012-10-17", "Statement": body})


def _alnum(ctx, prefix: str) -> str:
    return "".join(c for c in ctx.unique_name(prefix) if c.isalnum() or c == "_")[:40]


def _until(read, done, what: str, budget_s: float = 180.0):
    deadline = time.monotonic() + budget_s
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle in {budget_s:.0f} s; last status {last.get('status')!r}")
        time.sleep(2)


def _absent(read, what: str, budget_s: float = 120.0) -> None:
    """Read until the resource answers ResourceNotFoundException."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still readable {budget_s:.0f} s after its delete")
        time.sleep(2)


def _drop_policy(ac, engine_id: str, policy_id: str) -> None:
    try:
        ac.delete_policy(policyEngineId=engine_id, policyId=policy_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _absent(lambda: ac.get_policy_summary(policyEngineId=engine_id, policyId=policy_id), "the policy")


def _drop_engine(ac, engine_id: str) -> None:
    try:
        ac.delete_policy_engine(policyEngineId=engine_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _absent(lambda: ac.get_policy_engine_summary(policyEngineId=engine_id), "the policy engine")


def _gateway(ctx, ac) -> str:
    """A READY gateway with an IAM authorizer, owned by the check; returns its ARN."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-xsvc-pegw-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_unless_gone(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    made = None
    for attempt in range(8):
        try:
            made = ac.create_gateway(name=ctx.unique_name("sim2real-pegw-")[:48], roleArn=role_arn,
                                     authorizerType="AWS_IAM", protocolType="MCP",
                                     tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # a role this new may not be assumable yet; only that refusal is waited out
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 16))
    gateway_id = made["gatewayId"]
    ctx.on_cleanup(lambda gid=gateway_id: _drop_gateway(ac, gid))
    ready = _until(lambda: ac.get_gateway(gatewayIdentifier=gateway_id),
                   lambda g: g["status"] not in _SETTLING, "the gateway")
    assert ready["status"] == "READY", f"the gateway settled {ready['status']!r}"
    return made["gatewayArn"]


def _unless_gone(fn, code: str):
    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != code:
                raise
    return call


def _drop_gateway(ac, gateway_id: str) -> None:
    try:
        ac.delete_gateway(gatewayIdentifier=gateway_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _absent(lambda: ac.get_gateway(gatewayIdentifier=gateway_id), "the gateway", 180.0)


def _retire_key(kms, key_id: str) -> None:
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NotFoundException":
            raise


def _refused(call) -> tuple[str, str]:
    try:
        call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError("the call answered where a refusal was expected")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeletePolicy in an engine under a customer key is refused while the key policy denies the caller
    the key, and the policy stays; once the deny is lifted the same delete removes it.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/policy-encryption.html
    """
    kms = ctx.client("kms")
    ac = ctx.client("bedrock-agentcore-control")

    key = kms.create_key(
        Description="sim2real policy engine key",
        KeySpec="SYMMETRIC_DEFAULT", KeyUsage="ENCRYPT_DECRYPT",
        Policy=_key_policy(ctx.account),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(lambda kid=key["KeyId"]: _retire_key(kms, kid))

    engine = ac.create_policy_engine(name=_alnum(ctx, "s2rpe"), encryptionKeyArn=key["Arn"])
    engine_id, engine_arn = engine["policyEngineId"], engine["policyEngineArn"]
    ctx.on_cleanup(lambda eid=engine_id: _drop_engine(ac, eid))
    ready = _until(lambda: ac.get_policy_engine(policyEngineId=engine_id),
                   lambda e: e["status"] not in _SETTLING, "the policy engine")
    assert (ready["status"], ready.get("encryptionKeyArn")) == ("ACTIVE", key["Arn"]), (
        f"the engine settled {ready['status']!r} under key {ready.get('encryptionKeyArn')!r}"
    )

    gateway = _gateway(ctx, ac)
    statement = f'permit(principal, action, resource == AgentCore::Gateway::"{gateway}");'
    policy = ac.create_policy(
        policyEngineId=engine_id, name=_alnum(ctx, "s2rpol"),
        definition={"cedar": {"statement": statement}}, validationMode="IGNORE_ALL_FINDINGS",
    )
    policy_id = policy["policyId"]
    ctx.on_cleanup(lambda pid=policy_id: _drop_policy(ac, engine_id, pid))
    active = _until(lambda: ac.get_policy(policyEngineId=engine_id, policyId=policy_id),
                    lambda p: p["status"] not in _SETTLING, "the policy")
    assert active["status"] == "ACTIVE", f"the policy settled {active['status']!r}: {active.get('statusReasons')!r}"

    kms.put_key_policy(KeyId=key["KeyId"], PolicyName="default",
                       Policy=_key_policy(ctx.account, locked_engine=engine_arn))
    ctx.on_cleanup(lambda kid=key["KeyId"]: kms.put_key_policy(
        KeyId=kid, PolicyName="default", Policy=_key_policy(ctx.account)))

    denial = ("AccessDeniedException",
              "Access denied for the specified KMS key. Verify the key policy grants the required permissions.")
    # A key policy change reaches every KMS host within seconds; the read repeats until it is refused.
    got = None
    for attempt in range(10):
        try:
            ac.get_policy(policyEngineId=engine_id, policyId=policy_id)
        except ClientError as exc:
            got = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        time.sleep(min(2 ** attempt, 8))
    assert got == denial, f"GetPolicy under the denied key answered {got!r}, expected {denial!r}"

    refused = _refused(lambda: ac.delete_policy(policyEngineId=engine_id, policyId=policy_id))
    assert refused == denial, f"DeletePolicy under the denied key answered {refused!r}, expected {denial!r}"
    kept = ac.get_policy_summary(policyEngineId=engine_id, policyId=policy_id)
    assert (kept["policyId"], kept["status"]) == (policy_id, "ACTIVE"), (
        f"after the refused delete the policy summary reads status {kept['status']!r}"
    )

    kms.put_key_policy(KeyId=key["KeyId"], PolicyName="default", Policy=_key_policy(ctx.account))
    for attempt in range(10):
        try:
            ac.delete_policy(policyEngineId=engine_id, policyId=policy_id)
            break
        except ClientError as exc:
            if (exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")) != denial or attempt == 9:
                raise
        time.sleep(min(2 ** attempt, 8))
    _absent(lambda: ac.get_policy_summary(policyEngineId=engine_id, policyId=policy_id), "the policy")
    missing = _refused(lambda: ac.get_policy(policyEngineId=engine_id, policyId=policy_id))
    assert missing[0] == "ResourceNotFoundException", (
        f"GetPolicy of the deleted policy answered code {missing[0]!r}, expected 'ResourceNotFoundException'"
    )
    assert policy_id in missing[1] and "not found" in missing[1], (
        f"the not-found message names the policy id: {policy_id in missing[1]}, "
        f"says 'not found': {'not found' in missing[1]}"
    )

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
