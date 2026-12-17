"""list-payment-connectors-single-item-pages-track-own-manager."""
from __future__ import annotations

import base64
import json
import os
import re
import time

from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

from behavioral_harness import tags

CHECK = "list-payment-connectors-single-item-pages-track-own-manager"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore-control"]

# PaymentManagerId and PaymentConnectorId in the API model.
_MANAGER_ID = re.compile(r"([0-9a-z]-?){1,100}-[0-9a-z]{10}")
_CONNECTOR_ID = re.compile(r"([0-9a-z_]-?){1,100}-[0-9a-z]{10}")


def _letters_digits(ctx, stem: str) -> str:
    """A unique name of letters and digits only, starting with a letter, at most 48 long."""
    return "".join(c for c in ctx.unique_name(stem) if c.isalnum())[:48]


def _stripe_privy_input(ctx) -> dict:
    signing = ec.generate_private_key(ec.SECP256R1()).private_bytes(
        serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )
    return {
        "stripePrivyConfiguration": {
            "appId": _letters_digits(ctx, "sim2realapp"),
            "appSecret": base64.b64encode(os.urandom(32)).decode("ascii"),
            "authorizationPrivateKey": base64.b64encode(signing).decode("ascii"),
            "authorizationId": _letters_digits(ctx, "sim2realauthz"),
        }
    }


def _until(read, done, what: str, timeout_s: float = 240.0):
    left = None
    deadline = time.monotonic() + timeout_s
    while True:
        left = read()
        if done(left):
            return left
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not settle within {timeout_s}s; last read {left!r}")
        time.sleep(2)


def _gone_after(delete, read, what: str, timeout_s: float = 50.0) -> None:
    """Delete, then poll the read until it answers ResourceNotFoundException."""
    try:
        delete()
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still readable {timeout_s}s after its delete")
        time.sleep(2)


def _missing(read) -> tuple[str, str]:
    """Poll read() until it raises; return the error code and message."""
    deadline = time.monotonic() + 60
    while True:
        try:
            read()
        except ClientError as exc:
            return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
        if time.monotonic() > deadline:
            raise AssertionError("the deleted connector was still readable after 60s")
        time.sleep(2)


def _drop(call, code: str, **kwargs) -> None:
    try:
        call(**kwargs)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != code:
            raise


def _with_role_propagation(create):
    """Retry a create refused while a just-written role policy is not yet in effect."""
    for attempt in range(8):
        try:
            return create()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 20))
    raise AssertionError("unreachable")


def _connector_ids(client, manager_id: str, size: int) -> tuple[list[str], dict]:
    ids: list[str] = []
    rows: dict = {}
    kwargs = {"paymentManagerId": manager_id, "maxResults": size}
    for _ in range(20):
        page = client.list_payment_connectors(**kwargs)
        items = page["paymentConnectors"]
        assert len(items) <= size, f"maxResults={size} returned {len(items)} connectors"
        for item in items:
            ids.append(item["paymentConnectorId"])
            rows[item["paymentConnectorId"]] = item
        if not page.get("nextToken"):
            return ids, rows
        kwargs["nextToken"] = page["nextToken"]
    raise AssertionError("ListPaymentConnectors still returned nextToken after 20 pages")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListPaymentConnectors pages a manager's connectors one at a time with each exactly once and
    fields matching GetPaymentConnector, and a deleted connector leaves the listing.
    """
    client = ctx.client("bedrock-agentcore-control")
    iam = ctx.client("iam")

    role_name = ctx.unique_name("sim2real-paymgr-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop(iam.delete_role, "NoSuchEntity", RoleName=role_name))
    partition = role_arn.split(":")[1]
    # The manager's role creates and tags the manager's workload identity in this account.
    permissions = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": "bedrock-agentcore:*",
            "Resource": f"arn:{partition}:bedrock-agentcore:{ctx.region}:{ctx.account}:*",
        }],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="manager-identity", PolicyDocument=json.dumps(permissions))
    ctx.on_cleanup(lambda: _drop(
        iam.delete_role_policy, "NoSuchEntity", RoleName=role_name, PolicyName="manager-identity"
    ))

    cred_name = "".join(c if c.isalnum() or c in "-_" else "-" for c in ctx.unique_name("sim2real-pconn-cred-"))
    cred_arn = client.create_payment_credential_provider(
        name=cred_name,
        credentialProviderVendor="StripePrivy",
        providerConfigurationInput=_stripe_privy_input(ctx),
        tags={"sim2real": CHECK},
    )["credentialProviderArn"]
    ctx.on_cleanup(
        lambda: _drop(client.delete_payment_credential_provider, "ResourceNotFoundException", name=cred_name)
    )

    manager_name = _letters_digits(ctx, "sim2realpgmgr")
    manager_id = _with_role_propagation(lambda: client.create_payment_manager(
        name=manager_name,
        authorizerType="AWS_IAM",
        roleArn=role_arn,
        tags={"sim2real": CHECK},
    ))["paymentManagerId"]
    ctx.on_cleanup(lambda: _gone_after(
        lambda: client.delete_payment_manager(paymentManagerId=manager_id),
        lambda: client.get_payment_manager(paymentManagerId=manager_id),
        f"payment manager {manager_id}",
    ))
    assert _MANAGER_ID.fullmatch(manager_id) and 12 <= len(manager_id) <= 211, (
        f"paymentManagerId has the wrong shape ({len(manager_id)} chars)"
    )
    manager = _until(
        lambda: client.get_payment_manager(paymentManagerId=manager_id),
        lambda r: r["status"] != "CREATING",
        "the payment manager",
    )
    assert manager["status"] == "READY", f"the payment manager settled {manager['status']!r}, expected READY"

    connectors: dict[str, str] = {}
    for label in ("first", "second"):
        name = _letters_digits(ctx, f"sim2real{label}")
        made = client.create_payment_connector(
            paymentManagerId=manager_id,
            name=name,
            type="StripePrivy",
            credentialProviderConfigurations=[{"stripePrivy": {"credentialProviderArn": cred_arn}}],
        )
        cid = made["paymentConnectorId"]
        ctx.on_cleanup(lambda c=cid: _gone_after(
            lambda: client.delete_payment_connector(paymentManagerId=manager_id, paymentConnectorId=c),
            lambda: client.get_payment_connector(paymentManagerId=manager_id, paymentConnectorId=c),
            f"payment connector {c}",
        ))
        assert _CONNECTOR_ID.fullmatch(cid) and 12 <= len(cid) <= 211, (
            f"the {label} paymentConnectorId has the wrong shape ({len(cid)} chars)"
        )
        connectors[cid] = name
    assert len(connectors) == 2, "both CreatePaymentConnector calls returned the same id"

    for cid in connectors:
        settled = _until(
            lambda c=cid: client.get_payment_connector(paymentManagerId=manager_id, paymentConnectorId=c),
            lambda r: r["status"] != "CREATING",
            f"connector {cid}",
        )
        assert settled["status"] == "READY", f"connector settled {settled['status']!r}, expected READY"

    ids, rows = _until(
        lambda: _connector_ids(client, manager_id, 1),
        lambda got: set(got[0]) == set(connectors),
        "single-item connector pages",
    )
    assert sorted(ids) == sorted(connectors), f"single-item pages listed {ids!r}, expected {sorted(connectors)!r}"
    for cid, name in connectors.items():
        row = rows[cid]
        got = client.get_payment_connector(paymentManagerId=manager_id, paymentConnectorId=cid)
        assert (row["name"], row["type"], row["status"]) == (name, "StripePrivy", got["status"]), (
            f"listed connector {(row['name'], row['type'], row['status'])!r} disagrees with Get "
            f"{(got['name'], got['type'], got['status'])!r}"
        )

    whole, _ = _connector_ids(client, manager_id, 100)
    assert sorted(whole) == sorted(ids), f"one full page listed {whole!r}, single-item pages {ids!r}"

    removed = next(iter(connectors))
    client.delete_payment_connector(paymentManagerId=manager_id, paymentConnectorId=removed)
    remaining = sorted(c for c in connectors if c != removed)
    after, _ = _until(
        lambda: _connector_ids(client, manager_id, 1),
        lambda got: sorted(got[0]) == remaining,
        "the listing after a connector delete",
    )
    assert sorted(after) == remaining, f"after the delete the pages listed {after!r}, expected {remaining!r}"
    got = _missing(lambda: client.get_payment_connector(paymentManagerId=manager_id, paymentConnectorId=removed))
    expected = ("ResourceNotFoundException", f"Payment connector not found: {removed}")
    assert got == expected, f"reading the deleted connector answered {got!r}, expected {expected!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
