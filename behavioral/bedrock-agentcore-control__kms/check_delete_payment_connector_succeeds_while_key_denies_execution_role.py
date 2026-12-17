"""delete-payment-connector-succeeds-while-key-denies-execution-role."""
from __future__ import annotations

import base64
import json
import os
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-payment-connector-succeeds-while-key-denies-execution-role"
GROUP = "encryption"
SERVICES = ["bedrock-agentcore-control", "kms"]

_CONTEXT_KEY = "kms:EncryptionContext:aws:payments-manager:arn"
_MASK = "[UNAVAILABLE]"
_UUID = r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"
_MANAGER_ID = re.compile(r"([0-9a-z][-]?){1,100}-[0-9a-z]{10}")
_CONNECTOR_ID = re.compile(r"([0-9a-z_][-]?){1,100}-[0-9a-z]{10}")


def _ignore_missing(undo, *codes: str):
    """A cleanup that runs ``undo``; only the named not-found codes count as already removed."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return go


def _policy_doc(account: str, blocked_role: str | None = None, manager_arn: str | None = None) -> str:
    """IAM in the account governs the key; optionally one role may not unwrap one manager's fields."""
    stmts = [{"Sid": "AccountGovernsKey", "Effect": "Allow",
              "Principal": {"AWS": f"arn:aws:iam::{account}:root"}, "Action": "kms:*", "Resource": "*"}]
    if blocked_role:
        stmts.append({"Sid": "BlockFieldUnwrap", "Effect": "Deny", "Principal": {"AWS": blocked_role},
                      "Action": "kms:Decrypt", "Resource": "*",
                      "Condition": {"StringEquals": {_CONTEXT_KEY: manager_arn}}})
    return json.dumps({"Version": "2012-10-17", "Statement": stmts})


def _schedule_key_removal(kms, key_id: str) -> None:
    """Schedule the key for deletion; an already-pending key is accepted only once read as such."""
    try:
        kms.schedule_key_deletion(KeyId=key_id, PendingWindowInDays=7)
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if code == "NotFoundException":
            return
        if code == "KMSInvalidStateException":
            if kms.describe_key(KeyId=key_id)["KeyMetadata"]["KeyState"] == "PendingDeletion":
                return
        raise


def _p256_private_key_b64() -> str:
    """A freshly generated P-256 private key in base64 PKCS8 DER, made up for this run only."""
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    raw = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    return base64.b64encode(raw).decode("ascii")


def _alnum_name(ctx, prefix: str) -> str:
    return "".join(ch for ch in ctx.unique_name(prefix) if ch.isalnum())[:48]


def _wait_steady(read, label: str, budget_s: float = 240.0) -> dict:
    """Read until the status leaves CREATING/UPDATING."""
    stop = time.monotonic() + budget_s
    while True:
        item = read()
        if item["status"] not in ("CREATING", "UPDATING"):
            return item
        if time.monotonic() > stop:
            raise AssertionError(f"{label} still {item['status']!r} after {budget_s:.0f} s")
        time.sleep(2)


def _wait_gone(read, label: str, budget_s: float = 120.0) -> str:
    """Read until ResourceNotFoundException; returns that refusal's message."""
    stop = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return exc.response["Error"].get("Message", "")
            raise
        if time.monotonic() > stop:
            raise AssertionError(f"{label} still readable {budget_s:.0f} s after its delete")
        time.sleep(2)


def _listed(ac, manager_id: str, connector_id: str) -> dict | None:
    """The ListPaymentConnectors row for ``connector_id``, following every page."""
    kwargs: dict = {"paymentManagerId": manager_id}
    while True:
        page = ac.list_payment_connectors(**kwargs)
        for row in page["paymentConnectors"]:
            if row["paymentConnectorId"] == connector_id:
                return row
        if not page.get("nextToken"):
            return None
        kwargs["nextToken"] = page["nextToken"]


def _execution_role(ctx, iam, key_arn: str) -> str:
    """The role AgentCore payments assumes to wrap and unwrap the manager's fields."""
    name = ctx.unique_name("sim2real-xsvc-paydel-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_ignore_missing(lambda n=name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        "CreateRole returned an ARN that is not this account's role of the requested name"
    )
    iam.put_role_policy(RoleName=name, PolicyName="wrap-fields", PolicyDocument=json.dumps({
        "Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Action": ["kms:GenerateDataKey", "kms:Decrypt", "kms:DescribeKey"],
            "Resource": key_arn}, {
            # the manager's workload identity is created and tagged as this role
            "Effect": "Allow", "Action": "bedrock-agentcore:*",
            "Resource": f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:*"}]}))
    ctx.on_cleanup(_ignore_missing(
        lambda n=name: iam.delete_role_policy(RoleName=n, PolicyName="wrap-fields"), "NoSuchEntity"))
    return arn


@tags("axis:happy-path", "cap:c7", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """DeletePaymentConnector removes a connector of a customer-key manager while the key policy denies
    the execution role Decrypt for that manager, since deletion needs no decryption.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/payments-encryption.html
    """
    kms = ctx.client("kms")
    iam = ctx.client("iam")
    ac = ctx.client("bedrock-agentcore-control")

    key = kms.create_key(Description="sim2real payment connector delete key", KeySpec="SYMMETRIC_DEFAULT",
                         KeyUsage="ENCRYPT_DECRYPT", Policy=_policy_doc(ctx.account),
                         Tags=[{"TagKey": "sim2real", "TagValue": CHECK}])["KeyMetadata"]
    ctx.on_cleanup(lambda kid=key["KeyId"]: _schedule_key_removal(kms, kid))
    assert re.fullmatch(_UUID, key["KeyId"]) and key["Arn"] == (
        f"arn:{key['Arn'].split(':')[1]}:kms:{ctx.region}:{ctx.account}:key/{key['KeyId']}"), (
        "CreateKey returned a key id or ARN that is not a key in this account and Region"
    )
    role_arn = _execution_role(ctx, iam, key["Arn"])

    provider_name = _alnum_name(ctx, "s2rdelprov")
    provider = ac.create_payment_credential_provider(
        name=provider_name, credentialProviderVendor="StripePrivy",
        providerConfigurationInput={"stripePrivyConfiguration": {
            "appId": _alnum_name(ctx, "appid"),
            "appSecret": base64.b64encode(os.urandom(32)).decode("ascii"),
            "authorizationPrivateKey": _p256_private_key_b64(),
            "authorizationId": _alnum_name(ctx, "authid"),
        }},
        tags={"sim2real": CHECK},
    )
    ctx.on_cleanup(_ignore_missing(
        lambda n=provider_name: ac.delete_payment_credential_provider(name=n), "ResourceNotFoundException"))

    manager = None
    for attempt in range(8):
        try:
            manager = ac.create_payment_manager(
                name=_alnum_name(ctx, "s2rdelmgr"), authorizerType="AWS_IAM", roleArn=role_arn,
                kmsKeyArn=key["Arn"], tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # a just-created role is refused until IAM propagates it; nothing else is waited out
            if exc.response["Error"]["Code"] != "ValidationException" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 16))
    assert manager is not None, "CreatePaymentManager never returned a manager"
    manager_id, manager_arn = manager["paymentManagerId"], manager["paymentManagerArn"]
    assert _MANAGER_ID.fullmatch(manager_id), "CreatePaymentManager returned an id outside the manager id pattern"
    assert re.fullmatch(rf"arn:[^:]+:bedrock-agentcore:{re.escape(ctx.region)}:{ctx.account}:payment-manager/"
                        rf"{re.escape(manager_id)}", manager_arn), (
        "CreatePaymentManager returned an ARN that is not this account's payment manager of the returned id"
    )

    def _drop_manager(mid=manager_id) -> None:
        _ignore_missing(lambda: ac.delete_payment_manager(paymentManagerId=mid), "ResourceNotFoundException")()
        _wait_gone(lambda: ac.get_payment_manager(paymentManagerId=mid), "the payment manager")

    ctx.on_cleanup(_drop_manager)
    steady = _wait_steady(lambda: ac.get_payment_manager(paymentManagerId=manager_id), "the payment manager")
    assert steady["status"] == "READY", f"the payment manager settled {steady['status']!r}, expected 'READY'"

    connector_name = _alnum_name(ctx, "s2rdelconn")
    connector = ac.create_payment_connector(
        paymentManagerId=manager_id, name=connector_name, description="settles the catalog agent's orders",
        type="StripePrivy",
        credentialProviderConfigurations=[{"stripePrivy": {
            "credentialProviderArn": provider["credentialProviderArn"]}}],
    )
    connector_id = connector["paymentConnectorId"]
    assert _CONNECTOR_ID.fullmatch(connector_id), "CreatePaymentConnector returned an id outside the connector id pattern"

    def _drop_connector(cid=connector_id) -> None:
        _ignore_missing(lambda: ac.delete_payment_connector(paymentManagerId=manager_id, paymentConnectorId=cid),
                        "ResourceNotFoundException")()
        _wait_gone(lambda: ac.get_payment_connector(paymentManagerId=manager_id, paymentConnectorId=cid),
                   "the payment connector")

    ctx.on_cleanup(_drop_connector)
    ready = _wait_steady(lambda: ac.get_payment_connector(paymentManagerId=manager_id,
                                                          paymentConnectorId=connector_id), "the payment connector")
    assert (ready["status"], ready["name"]) == ("READY", connector_name), (
        f"the connector settled {ready['status']!r} named {ready['name']!r}, expected READY named {connector_name!r}"
    )

    kms.put_key_policy(KeyId=key["KeyId"], PolicyName="default",
                       Policy=_policy_doc(ctx.account, blocked_role=role_arn, manager_arn=manager_arn))
    ctx.on_cleanup(lambda kid=key["KeyId"]: kms.put_key_policy(
        KeyId=kid, PolicyName="default", Policy=_policy_doc(ctx.account)))

    # The deny reaches every KMS host within seconds; the listing is reread until it shows the mask.
    row = _listed(ac, manager_id, connector_id) or {}
    for attempt in range(10):
        if row.get("name") == _MASK:
            break
        time.sleep(min(2 ** attempt, 8))
        row = _listed(ac, manager_id, connector_id) or {}
    assert (row.get("name"), row.get("status")) == (_MASK, "READY"), (
        f"under the denied key the connector lists as {row.get('name')!r} / {row.get('status')!r}, "
        f"expected {_MASK!r} / 'READY'"
    )

    deleted = ac.delete_payment_connector(paymentManagerId=manager_id, paymentConnectorId=connector_id)
    assert deleted["paymentConnectorId"] == connector_id, "DeletePaymentConnector answered for another connector id"
    assert deleted["status"] == "DELETING", (
        f"DeletePaymentConnector under the denied key answered status {deleted['status']!r}, expected 'DELETING'"
    )
    gone_msg = _wait_gone(lambda: ac.get_payment_connector(paymentManagerId=manager_id,
                                                           paymentConnectorId=connector_id), "the payment connector")
    read_missing = f"Payment connector not found: {connector_id}"
    assert gone_msg == read_missing, (
        f"GetPaymentConnector of the deleted connector answered {gone_msg!r}, expected {read_missing!r}"
    )
    assert _listed(ac, manager_id, connector_id) is None, "ListPaymentConnectors still lists the deleted connector"

    again = None
    try:
        ac.delete_payment_connector(paymentManagerId=manager_id, paymentConnectorId=connector_id)
    except ClientError as exc:
        again = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    not_found = f"Payment connector not found: connectorId={connector_id}, managerId={manager_id}"
    assert again == ("ResourceNotFoundException", not_found), (
        f"a second DeletePaymentConnector of the removed connector answered {again!r}, "
        f"expected ('ResourceNotFoundException', {not_found!r})"
    )

    kwargs: dict = {}
    manager_row = None
    while manager_row is None:
        page = ac.list_payment_managers(**kwargs)
        manager_row = next((m for m in page["paymentManagers"] if m["paymentManagerId"] == manager_id), None)
        if not page.get("nextToken"):
            break
        kwargs["nextToken"] = page["nextToken"]
    assert manager_row is not None, "ListPaymentManagers no longer lists the manager whose connector was deleted"
    assert manager_row["status"] == "READY", (
        f"the payment manager lists {manager_row['status']!r} after its connector was deleted, expected 'READY'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
