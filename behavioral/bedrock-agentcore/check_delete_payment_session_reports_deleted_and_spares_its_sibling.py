"""delete-payment-session-reports-deleted-and-spares-its-sibling."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-payment-session-reports-deleted-and-spares-its-sibling"
GROUP = "payments"
SERVICES = ["bedrock-agentcore"]

_SESSION_ID = re.compile(r"payment-session-[0-9a-zA-Z-]{15}")

_ROLE_TRUST = {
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
            "Action": [
                "bedrock-agentcore:CreateWorkloadIdentity",
                "bedrock-agentcore:GetWorkloadIdentity",
                "bedrock-agentcore:TagResource",
            ],
            "Resource": "*",
        }
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded and returned {result!r}")


def _alnum(text: str, lead: str) -> str:
    kept = "".join(c for c in text if c.isalnum())
    return (lead + kept)[:48]


def _manager_gone(control, manager_id: str) -> bool:
    try:
        control.get_payment_manager(paymentManagerId=manager_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    return False


def _service_role(ctx, control, users: list) -> str:
    """A role for the manager; its teardown refuses to run while a manager in ``users`` remains."""
    iam = ctx.client("iam")
    role = ctx.unique_name("sim2real-pay-del-")[:64]
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(_ROLE_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]

    def _delete_role() -> None:
        remaining = [mid for mid in users if not _manager_gone(control, mid)]
        if remaining:
            raise AssertionError(f"role kept: {len(remaining)} payment manager(s) still deleting")
        iam.delete_role(RoleName=role)

    ctx.on_cleanup(_teardown(_delete_role, "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role, PolicyName="workload-identity", PolicyDocument=json.dumps(_ROLE_PERMISSIONS)
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role, PolicyName="workload-identity"),
            "NoSuchEntity",
        )
    )
    return arn


def _drop_manager(control, manager_id: str) -> None:
    """Delete the manager and wait until it is gone, so its role outlives it."""
    try:
        control.delete_payment_manager(paymentManagerId=manager_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        if _manager_gone(control, manager_id):
            return
        time.sleep(2)
    raise AssertionError("payment manager still present 45 s after its delete")


def _ready_manager(ctx, control, role_arn: str, users: list) -> str:
    name = _alnum(ctx.unique_name("sim2realpaydel"), "m")
    created = None
    for attempt in range(8):
        try:
            created = control.create_payment_manager(
                name=name,
                authorizerType="AWS_IAM",
                roleArn=role_arn,
                tags={"sim2real": CHECK},
            )
            break
        except ClientError as exc:
            # A freshly made role and its inline policy fail the service's permission check, as
            # either code, until IAM propagates them.
            err = exc.response["Error"]
            text = err.get("Message", "")
            propagating = (err["Code"] == "ValidationException" and "permission" in text) or (
                err["Code"] == "AccessDeniedException" and "execution role" in text
            )
            if not propagating:
                raise
            time.sleep(min(2 ** attempt, 15))
    assert created is not None, "CreatePaymentManager kept refusing the new role's permissions"
    manager_id = created["paymentManagerId"]
    users.append(manager_id)
    ctx.on_cleanup(lambda mid=manager_id: _drop_manager(control, mid))
    deadline = time.monotonic() + 120
    while True:
        state = control.get_payment_manager(paymentManagerId=manager_id)["status"]
        if state == "READY":
            return created["paymentManagerArn"]
        assert state == "CREATING", f"payment manager reached {state!r} instead of READY"
        assert time.monotonic() < deadline, "payment manager still CREATING after 120 s"
        time.sleep(2)


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """DeletePaymentSession answers status DELETED, after which that session reads and deletes as
    not found while a second session of the same user and manager stays readable.
    """
    data = ctx.client("bedrock-agentcore")
    control = ctx.client("bedrock-agentcore-control")
    users: list = []
    manager_arn = _ready_manager(ctx, control, _service_role(ctx, control, users), users)
    user = ctx.unique_name("sim2real-payer-")

    doomed = data.create_payment_session(
        paymentManagerArn=manager_arn, userId=user, expiryTimeInMinutes=30
    )["paymentSession"]["paymentSessionId"]
    assert _SESSION_ID.fullmatch(doomed), f"CreatePaymentSession returned id {doomed!r}"
    ctx.on_cleanup(
        _teardown(
            lambda: data.delete_payment_session(
                paymentManagerArn=manager_arn, paymentSessionId=doomed, userId=user
            ),
            "ResourceNotFoundException",
        )
    )
    kept = data.create_payment_session(
        paymentManagerArn=manager_arn, userId=user, expiryTimeInMinutes=30
    )["paymentSession"]["paymentSessionId"]
    assert _SESSION_ID.fullmatch(kept), f"CreatePaymentSession returned id {kept!r}"
    ctx.on_cleanup(
        _teardown(
            lambda: data.delete_payment_session(
                paymentManagerArn=manager_arn, paymentSessionId=kept, userId=user
            ),
            "ResourceNotFoundException",
        )
    )
    assert doomed != kept, f"two CreatePaymentSession calls returned the same id {doomed!r}"

    answer = data.delete_payment_session(
        paymentManagerArn=manager_arn, paymentSessionId=doomed, userId=user
    )
    assert answer.get("status") == "DELETED", (
        f"DeletePaymentSession answered status {answer.get('status')!r}, expected 'DELETED'"
    )

    read = _refusal(
        lambda: data.get_payment_session(
            paymentManagerArn=manager_arn, paymentSessionId=doomed, userId=user
        )
    )
    assert read == ("ResourceNotFoundException", f"Payment session not found: {doomed}"), (
        f"GetPaymentSession of the deleted session answered {read!r}"
    )

    again = _refusal(
        lambda: data.delete_payment_session(
            paymentManagerArn=manager_arn, paymentSessionId=doomed, userId=user
        )
    )
    assert again == ("ResourceNotFoundException", f"Payment session not found: {doomed}"), (
        f"a second DeletePaymentSession of the same session answered {again!r}"
    )

    survivor = data.get_payment_session(
        paymentManagerArn=manager_arn, paymentSessionId=kept, userId=user
    )["paymentSession"]
    assert survivor["paymentSessionId"] == kept, (
        f"GetPaymentSession of the untouched session returned id {survivor['paymentSessionId']!r}"
    )
    assert survivor["userId"] == user, (
        f"the untouched session now reports userId {survivor['userId']!r}, expected {user!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
