"""delete-unknown-payment-instrument-rejected."""
from __future__ import annotations

import json
import re
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-unknown-payment-instrument-rejected"
GROUP = "payments"
SERVICES = ["bedrock-agentcore"]


def _refusal(call):
    """(code, message) of the ClientError ``call`` raises; a call that succeeds fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the request was accepted, expected a refusal: {answer!r}")


def _swallow(undo, *gone_codes: str):
    def cleanup() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return cleanup


def _manager_role(ctx, iam) -> str:
    """A role the payment manager runs as, allowed to manage its own workload identity."""
    role = ctx.unique_name("sim2real-pay-del-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    base = f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:workload-identity-directory/default"
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": [
                "bedrock-agentcore:CreateWorkloadIdentity",
                "bedrock-agentcore:GetWorkloadIdentity",
                "bedrock-agentcore:DeleteWorkloadIdentity",
                "bedrock-agentcore:TagResource",
            ],
            "Resource": [base, f"{base}/workload-identity/*"],
        }],
    }
    iam.put_role_policy(RoleName=role, PolicyName="identity", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_swallow(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="identity"), "NoSuchEntity"
    ))
    return arn


def _status(control, manager_id: str):
    try:
        return control.get_payment_manager(paymentManagerId=manager_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _wait_status(control, manager_id: str, want, budget_s: float = 300.0) -> None:
    deadline = time.monotonic() + budget_s
    while True:
        current = _status(control, manager_id)
        if current == want:
            return
        if current in ("CREATE_FAILED", "DELETE_FAILED"):
            raise AssertionError(f"payment manager reached {current!r} waiting for {want!r}")
        if time.monotonic() > deadline:
            raise AssertionError(f"payment manager still {current!r} after {budget_s}s, wanted {want!r}")
        time.sleep(2)


def _remove_manager(control, manager_id: str) -> None:
    """Delete the manager and wait until reads stop finding it, so its role outlives it."""
    if _status(control, manager_id) is None:
        return
    try:
        control.delete_payment_manager(paymentManagerId=manager_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _wait_status(control, manager_id, None)


def _open_manager(ctx, control, role_arn: str) -> dict:
    """CreatePaymentManager, retried a bounded number of times while the new role propagates."""
    name = "sim2realdel" + secrets.token_hex(5)
    for attempt in range(1, 9):
        try:
            return control.create_payment_manager(
                name=name, authorizerType="AWS_IAM", roleArn=role_arn, tags={"sim2real": CHECK}
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ValidationException", "AccessDeniedException"):
                raise
            if attempt == 8:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("CreatePaymentManager never returned")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """DeletePaymentInstrument naming an instrument a live payment manager never held is refused
    ResourceNotFoundException, a repeated delete is refused identically, and the same delete is
    denied once the manager itself is gone.
    """
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")
    payments = ctx.client("bedrock-agentcore")

    role_arn = _manager_role(ctx, iam)
    manager = _open_manager(ctx, control, role_arn)
    manager_id, manager_arn = manager["paymentManagerId"], manager["paymentManagerArn"]
    ctx.on_cleanup(lambda m=manager_id: _remove_manager(control, m))
    assert isinstance(manager_id, str) and 12 <= len(manager_id) <= 211 and re.fullmatch(
        r"([0-9a-z]-?){1,100}-[0-9a-z]{10}", manager_id
    ), f"CreatePaymentManager returned paymentManagerId {manager_id!r}"
    expected_arn = f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:payment-manager/{manager_id}"
    assert manager_arn == expected_arn, (
        f"CreatePaymentManager returned paymentManagerArn {manager_arn!r}, expected {expected_arn!r}"
    )
    _wait_status(control, manager_id, "READY")

    user = ctx.unique_name("sim2real-buyer-")
    held = payments.list_payment_instruments(paymentManagerArn=manager_arn, userId=user)
    assert held.get("paymentInstruments") == [], (
        f"a fresh payment manager lists instruments for a new user: {held.get('paymentInstruments')!r}"
    )

    instrument_id = "payment-instrument-" + secrets.token_hex(8)[:15]
    target = {
        "paymentManagerArn": manager_arn,
        "userId": user,
        "paymentConnectorId": "sim2realpc-" + secrets.token_hex(5),
        "paymentInstrumentId": instrument_id,
    }
    first = _refusal(lambda: payments.delete_payment_instrument(**target))
    code, message = first
    assert code == "ResourceNotFoundException", (
        f"deleting an instrument the manager never held answered code {code!r}"
    )
    assert message.startswith("Payment instrument not found: ") and message.endswith(instrument_id), (
        f"deleting an instrument the manager never held answered message {message!r}"
    )
    again = _refusal(lambda: payments.delete_payment_instrument(**target))
    assert again == first, f"a repeated delete of the same unknown instrument answered {again!r}"

    still = payments.list_payment_instruments(paymentManagerArn=manager_arn, userId=user)
    assert still.get("paymentInstruments") == [], (
        f"the refused deletes left instruments listed: {still.get('paymentInstruments')!r}"
    )

    _remove_manager(control, manager_id)
    orphaned = _refusal(lambda: payments.delete_payment_instrument(**target))
    assert orphaned == ("AccessDeniedException", "Payment manager not found"), (
        f"the same delete after the manager was removed answered {orphaned!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
