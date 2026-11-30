"""payment-instrument-balance-unknown-instrument-rejected."""
from __future__ import annotations

import json
import secrets
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "payment-instrument-balance-unknown-instrument-rejected"
GROUP = "payments"
SERVICES = ["bedrock-agentcore"]

_TRUSTED = "bedrock-agentcore.amazonaws.com"


def _error(fn):
    """The (code, message) of the ClientError fn raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it returned {result!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _create_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-behav-pm-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": _TRUSTED},
            "Action": "sts:AssumeRole",
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    # The manager provisions its workload identity as this role.
    directory = f"arn:aws:bedrock-agentcore:{ctx.region}:{ctx.account}:workload-identity-directory/"
    policy = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": [
                "bedrock-agentcore:CreateWorkloadIdentity",
                "bedrock-agentcore:DeleteWorkloadIdentity",
                "bedrock-agentcore:GetWorkloadIdentity",
                "bedrock-agentcore:TagResource",
            ],
            "Resource": [directory + "default", directory + "default/workload-identity/*"],
        }],
    }
    iam.put_role_policy(
        RoleName=name, PolicyName="workload-identity", PolicyDocument=json.dumps(policy)
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="workload-identity"),
        "NoSuchEntity",
    ))
    return arn


def _create_manager(control, name: str, role_arn: str) -> dict:
    """CreatePaymentManager, retried while the new role is still propagating."""
    for attempt in range(8):
        try:
            return control.create_payment_manager(
                name=name, authorizerType="AWS_IAM", roleArn=role_arn,
                tags={"sim2real": CHECK},
            )
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("ValidationException", "AccessDeniedException") or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _manager_status(control, manager_id: str) -> str | None:
    try:
        return control.get_payment_manager(paymentManagerId=manager_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _await_ready(control, manager_id: str, budget_s: float = 300.0) -> None:
    """Poll the manager until it reads READY; raise on CREATE_FAILED or timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        status = _manager_status(control, manager_id)
        if status == "READY":
            return
        if status == "CREATE_FAILED":
            raise AssertionError("the payment manager reached CREATE_FAILED, expected READY")
        if time.monotonic() > deadline:
            raise AssertionError(f"payment manager still {status!r} after {budget_s}s")
        time.sleep(2)


def _delete_manager(control, manager_id: str, budget_s: float = 300.0) -> None:
    """Delete the manager and wait until it reads as gone, so its role outlives it."""
    if _manager_status(control, manager_id) is None:
        return
    try:
        control.delete_payment_manager(paymentManagerId=manager_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + budget_s
    while True:
        if _manager_status(control, manager_id) is None:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"payment manager still present {budget_s}s after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A balance read naming an unknown instrument under a live payment manager is refused
    ResourceNotFoundException, and once the manager is deleted the same read is denied instead.
    No instrument is created: that needs a vendor wallet provider outside the account.
    """
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    role_arn = _create_role(ctx, iam)
    created = _create_manager(control, "sim2real" + secrets.token_hex(6), role_arn)
    manager_id, manager_arn = created["paymentManagerId"], created["paymentManagerArn"]
    ctx.on_cleanup(lambda mid=manager_id: _delete_manager(control, mid))

    _await_ready(control, manager_id)

    user_id = ctx.unique_name("sim2real-user-")
    listed = data.list_payment_instruments(paymentManagerArn=manager_arn, userId=user_id)
    own = listed.get("paymentInstruments", [])
    assert own == [], f"a new payment manager listed instruments it never had: {own!r}"

    instrument_id = "payment-instrument-" + secrets.token_hex(8)[:15]
    balance = {
        "paymentManagerArn": manager_arn,
        "userId": user_id,
        "paymentConnectorId": "sim2realconn-" + secrets.token_hex(5),
        "paymentInstrumentId": instrument_id,
        "chain": "BASE_SEPOLIA",
        "token": "USDC",
    }
    live_code, live_message = _error(lambda: data.get_payment_instrument_balance(**balance))
    assert live_code == "ResourceNotFoundException", (
        f"a balance read of an unknown instrument under a live manager answered {live_code!r}"
    )
    assert (
        live_message.startswith("Payment instrument not found: ")
        and live_message.endswith(" for the given user and manager.")
        and instrument_id in live_message
    ), f"the unknown-instrument refusal read {live_message!r}, expected it to name the instrument"

    _delete_manager(control, manager_id)
    gone = _error(lambda: data.get_payment_instrument_balance(**balance))
    assert gone == ("AccessDeniedException", "Payment manager not found"), (
        f"the same balance read after the manager was deleted answered {gone!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
