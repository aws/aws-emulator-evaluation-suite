"""get-payment-session-malformed-id-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "get-payment-session-malformed-id-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }
    ],
}
_ROLE_PERMISSIONS = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["bedrock-agentcore:CreateWorkloadIdentity", "bedrock-agentcore:GetWorkloadIdentity"],
            "Resource": "*",
        }
    ],
}


def _budget_s(ctx, cap: float, reserve: float = 0.0, floor: float = 10.0) -> float:
    """Wait seconds: at most ``cap``, ``reserve`` short of the time left, at least ``floor``."""
    left = ctx.time_left()
    return cap if left is None else max(floor, min(cap, left - reserve))


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call returned {answer!r}")


def _gone_ok(undo, *codes):
    """Cleanup that runs ``undo`` and tolerates only the resource's not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in codes:
                raise

    return run_undo


def _manager_name(ctx) -> str:
    raw = "".join(c for c in ctx.unique_name("sim2realpsid") if c.isalnum())
    return raw[:48]


def _create_manager(control, name, role_arn):
    """The service checks the role's permissions on create; retry only while IAM propagates."""
    for attempt in range(10):
        try:
            return control.create_payment_manager(name=name, authorizerType="AWS_IAM", roleArn=role_arn)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "required permission" not in err.get("Message", ""):
                raise
            time.sleep(min(4 * (attempt + 1), 20))
    raise AssertionError("CreatePaymentManager kept refusing the new role after 10 attempts")


def _wait_manager_ready(ctx, control, manager_id):
    deadline = time.monotonic() + _budget_s(ctx, 180.0, 60)
    status, pause = None, 1.0
    while time.monotonic() < deadline:
        status = control.get_payment_manager(paymentManagerId=manager_id)["status"]
        if status not in ("CREATING", "PENDING", "UPDATING"):
            break
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    assert status == "READY", f"payment manager should reach READY, got {status!r}"


def _wait_manager_gone(control, manager_id, budget_s=120.0):
    control.delete_payment_manager(paymentManagerId=manager_id)
    deadline, pause = time.monotonic() + budget_s, 1.0
    while time.monotonic() < deadline:
        try:
            control.get_payment_manager(paymentManagerId=manager_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError(f"payment manager still present {budget_s} s after its delete")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """On a live payment manager, GetPaymentSession refuses a paymentSessionId outside its fixed
    31-character payment-session- form with ValidationException, while the live session reads back.
    """
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    role_name = ctx.unique_name("sim2real-psid-role")[:64]
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST))["Role"]["Arn"]
    ctx.on_cleanup(_gone_ok(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="payments-manager", PolicyDocument=json.dumps(_ROLE_PERMISSIONS))
    ctx.on_cleanup(
        _gone_ok(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="payments-manager"), "NoSuchEntity")
    )

    created = _create_manager(control, _manager_name(ctx), role_arn)
    manager_id = created["paymentManagerId"]
    manager_arn = created["paymentManagerArn"]
    ctx.on_cleanup(_gone_ok(lambda: _wait_manager_gone(control, manager_id), "ResourceNotFoundException"))
    _wait_manager_ready(ctx, control, manager_id)

    user_id = ctx.unique_name("sim2real-psid-user")
    session = data.create_payment_session(paymentManagerArn=manager_arn, expiryTimeInMinutes=15, userId=user_id)[
        "paymentSession"
    ]
    session_id = session["paymentSessionId"]
    assert re.fullmatch(r"payment-session-[0-9a-zA-Z-]{15}", session_id), (
        f"CreatePaymentSession should mint a payment-session- id with 15 alphanumeric or hyphen characters, "
        f"got one of length {len(session_id)}"
    )
    ctx.on_cleanup(
        _gone_ok(
            lambda: data.delete_payment_session(
                paymentManagerArn=manager_arn, paymentSessionId=session_id, userId=user_id
            ),
            "ResourceNotFoundException",
        )
    )

    # Positive control: the live session's own id reads back the session it names.
    got = data.get_payment_session(paymentManagerArn=manager_arn, paymentSessionId=session_id, userId=user_id)
    assert got["paymentSession"]["paymentSessionId"] == session_id, (
        f"GetPaymentSession should return the session asked for, got id length "
        f"{len(got['paymentSession']['paymentSessionId'])}"
    )

    # One character changed: the same 31-character id with an underscore the pattern forbids.
    malformed = session_id[:-1] + "_"
    refused = _refusal(
        lambda: data.get_payment_session(paymentManagerArn=manager_arn, paymentSessionId=malformed, userId=user_id)
    )
    expected = (
        "ValidationException",
        "1 validation error detected: Value at 'paymentSessionId' failed to satisfy constraint: "
        "Member must satisfy regular expression pattern: payment-session-[0-9a-zA-Z-]{15}",
    )
    assert refused == expected, (
        f"a paymentSessionId outside payment-session-[0-9a-zA-Z-]{{15}} should be a ValidationException, got {refused!r}"
    )

    # The refused read changed nothing: the live session still reads back, unexpired.
    again = data.get_payment_session(paymentManagerArn=manager_arn, paymentSessionId=session_id, userId=user_id)
    assert again["paymentSession"]["expiryTimeInMinutes"] == 15, (
        f"the live session should keep expiryTimeInMinutes 15, got {again['paymentSession'].get('expiryTimeInMinutes')!r}"
    )
    assert again["paymentSession"]["userId"] == user_id, (
        f"the live session should keep its userId, got {again['paymentSession'].get('userId')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
