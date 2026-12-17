"""get-payment-connector-masks-fields-unavailable-while-key-denies-execution-role."""
from __future__ import annotations

import base64
import json
import os
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-payment-connector-masks-fields-unavailable-while-key-denies-execution-role"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_MANAGER_CONTEXT = "kms:EncryptionContext:aws:payments-manager:arn"
_UNAVAILABLE = "[UNAVAILABLE]"


def _tolerate(fn, *codes: str):
    """Cleanup that calls ``fn``; only the resource's own not-found codes mean it is already gone."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return call


def _key_policy(account: str, *, role_arn: str | None = None, manager_arn: str | None = None) -> str:
    """Account-administered key; with a role and manager, that role may not unwrap the manager's fields."""
    root = f"arn:aws:iam::{account}:root"
    body = [{"Sid": "Administer", "Effect": "Allow", "Principal": {"AWS": root},
             "Action": "kms:*", "Resource": "*"}]
    if role_arn:
        body.append({"Sid": "RoleMayNotUnwrap", "Effect": "Deny", "Principal": {"AWS": role_arn},
                     "Action": "kms:Decrypt", "Resource": "*",
                     "Condition": {"StringEquals": {_MANAGER_CONTEXT: manager_arn}}})
    return json.dumps({"Version": "2012-10-17", "Statement": body})


def _fabricated_signing_key() -> str:
    """A throwaway base64 PKCS8 DER P-256 private key, the form the credential provider accepts."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    der = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8,
        serialization.NoEncryption())
    return base64.b64encode(der).decode("ascii")


def _letters(ctx, prefix: str) -> str:
    return "".join(c for c in ctx.unique_name(prefix) if c.isalnum())[:48]


def _settled(read, what: str, budget_s: float = 240.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        got = read()
        if got["status"] not in ("CREATING", "UPDATING"):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} stayed {got['status']!r} for {budget_s:.0f} s")
        time.sleep(2)


def _until_not_found(read, what: str, budget_s: float = 90.0) -> None:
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


def _role(ctx, iam, key_arn: str) -> str:
    """The execution role the service assumes to wrap and unwrap the manager's fields."""
    name = ctx.unique_name("sim2real-xsvc-payrole-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_tolerate(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="field-encryption", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"],
             "Resource": key_arn},
            {"Effect": "Allow", "Action": "bedrock-agentcore:*",
             "Resource": f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:*"}]}))
    ctx.on_cleanup(_tolerate(lambda: iam.delete_role_policy(RoleName=name, PolicyName="field-encryption"),
                             "NoSuchEntity"))
    return arn


def _connector_row(ac, manager_id: str, connector_id: str) -> dict | None:
    token = None
    while True:
        page = ac.list_payment_connectors(paymentManagerId=manager_id, **({"nextToken": token} if token else {}))
        for row in page["paymentConnectors"]:
            if row["paymentConnectorId"] == connector_id:
                return row
        token = page.get("nextToken")
        if not token:
            return None


@tags("axis:happy-path", "cap:c7", "concern:representation", "plane:control")
def run(ctx) -> None:
    """While the key policy denies the payment manager's execution role Decrypt, GetPaymentConnector
    still answers with the key-protected name and description read as [UNAVAILABLE], and the
    ListPaymentConnectors row with its name read so; lifting the deny makes the get return both in clear.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/payments-encryption.html
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    ac = ctx.client("bedrock-agentcore-control")

    key = kms.create_key(
        Description="sim2real payment fields key",
        KeySpec="SYMMETRIC_DEFAULT", KeyUsage="ENCRYPT_DECRYPT",
        Policy=_key_policy(ctx.account),
        Tags=[{"TagKey": "sim2real", "TagValue": CHECK}],
    )["KeyMetadata"]
    ctx.on_cleanup(_tolerate(lambda kid=key["KeyId"]: kms.schedule_key_deletion(
        KeyId=kid, PendingWindowInDays=7), "NotFoundException"))
    role_arn = _role(ctx, iam, key["Arn"])

    provider = _letters(ctx, "s2rpayprov")
    made_provider = ac.create_payment_credential_provider(
        name=provider, credentialProviderVendor="StripePrivy",
        providerConfigurationInput={"stripePrivyConfiguration": {
            "appId": _letters(ctx, "app"),
            "appSecret": base64.b64encode(os.urandom(32)).decode("ascii"),
            "authorizationPrivateKey": _fabricated_signing_key(),
            "authorizationId": _letters(ctx, "auth"),
        }},
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_tolerate(lambda: ac.delete_payment_credential_provider(name=provider),
                             "ResourceNotFoundException"))

    manager = None
    for attempt in range(8):
        try:
            manager = ac.create_payment_manager(
                name=_letters(ctx, "s2rpaymgr"), authorizerType="AWS_IAM", roleArn=role_arn,
                kmsKeyArn=key["Arn"], tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # the new role's permissions take effect eventually; only that refusal is waited out
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 16))
    manager_id, manager_arn = manager["paymentManagerId"], manager["paymentManagerArn"]
    ctx.on_cleanup(lambda mid=manager_id: (
        _tolerate(lambda: ac.delete_payment_manager(paymentManagerId=mid), "ResourceNotFoundException")(),
        _until_not_found(lambda: ac.get_payment_manager(paymentManagerId=mid), "the payment manager")))
    ready = _settled(lambda: ac.get_payment_manager(paymentManagerId=manager_id), "the payment manager")
    assert ready["status"] == "READY", f"the payment manager settled {ready['status']!r}"

    name, description = _letters(ctx, "s2rconn"), "pays for the reporting agent's lookups"
    connector = ac.create_payment_connector(
        paymentManagerId=manager_id, name=name, description=description, type="StripePrivy",
        credentialProviderConfigurations=[{"stripePrivy": {
            "credentialProviderArn": made_provider["credentialProviderArn"]}}],
    )
    connector_id = connector["paymentConnectorId"]
    ctx.on_cleanup(lambda cid=connector_id: (
        _tolerate(lambda: ac.delete_payment_connector(paymentManagerId=manager_id, paymentConnectorId=cid),
                  "ResourceNotFoundException")(),
        _until_not_found(lambda: ac.get_payment_connector(paymentManagerId=manager_id, paymentConnectorId=cid),
                         "the payment connector")))
    read = lambda: ac.get_payment_connector(paymentManagerId=manager_id, paymentConnectorId=connector_id)  # noqa: E731
    clear = _settled(read, "the payment connector")
    assert (clear["status"], clear["name"], clear.get("description")) == ("READY", name, description), (
        f"the connector settled {clear['status']!r} reading {clear['name']!r} / {clear.get('description')!r}"
    )

    kms.put_key_policy(KeyId=key["KeyId"], PolicyName="default",
                       Policy=_key_policy(ctx.account, role_arn=role_arn, manager_arn=manager_arn))
    ctx.on_cleanup(lambda kid=key["KeyId"]: kms.put_key_policy(
        KeyId=kid, PolicyName="default", Policy=_key_policy(ctx.account)))

    masked = ("READY", _UNAVAILABLE, _UNAVAILABLE)
    # A key policy change reaches every KMS host within seconds; the read repeats until it takes hold.
    seen = _fields(_converged(read, lambda c: _fields(c) == masked))
    assert seen == masked, f"under the denied key the connector reads {seen!r}, expected {masked!r}"
    listed = _converged(lambda: _connector_row(ac, manager_id, connector_id) or {},
                        lambda r: r.get("name") == _UNAVAILABLE)
    assert (listed.get("paymentConnectorId"), listed.get("name"), listed.get("status")) == (
        connector_id, _UNAVAILABLE, "READY"), (
        f"ListPaymentConnectors shows the connector as {listed.get('name')!r} / {listed.get('status')!r}"
    )

    kms.put_key_policy(KeyId=key["KeyId"], PolicyName="default", Policy=_key_policy(ctx.account))
    restored = _fields(_converged(read, lambda c: c["name"] == name))
    assert restored == ("READY", name, description), (
        f"after the deny was lifted the connector reads {restored!r}"
    )


def _fields(connector: dict) -> tuple:
    return connector["status"], connector["name"], connector.get("description")


def _converged(read, done, attempts: int = 10) -> dict:
    """The first read ``done`` accepts, backing off between reads; the last read when none is."""
    got = read()
    for attempt in range(attempts - 1):
        if done(got):
            return got
        time.sleep(min(2 ** attempt, 8))
        got = read()
    return got

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
