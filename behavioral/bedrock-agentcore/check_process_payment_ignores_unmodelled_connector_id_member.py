"""process-payment-ignores-unmodelled-connector-id-member."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "process-payment-ignores-unmodelled-connector-id-member"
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
_GRANTS = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": [
                "bedrock-agentcore:CreateWorkloadIdentity",
                "bedrock-agentcore:GetWorkloadIdentity",
                "bedrock-agentcore:DeleteWorkloadIdentity",
                "bedrock-agentcore:GetWorkloadAccessToken",
            ],
            "Resource": "*",
        }
    ],
}


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    out.pop("ResponseMetadata", None)
    raise AssertionError(f"ProcessPayment was expected to be refused but answered {out!r}")


def _gone_ok(fn, *codes: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in codes:
            raise


def _manager_name(ctx) -> str:
    raw = "".join(c for c in ctx.unique_name("sim2realppc") if c.isalnum())
    return raw.lower()[:40]


def _drop_manager(control, manager_id: str) -> None:
    _gone_ok(lambda: control.delete_payment_manager(paymentManagerId=manager_id), "ResourceNotFoundException")
    for _ in range(30):
        try:
            status = control.get_payment_manager(paymentManagerId=manager_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        time.sleep(2)
    raise AssertionError(f"payment manager did not finish deleting; last status {status!r}")


def _create_manager(ctx, control, role_arn: str) -> tuple:
    """CreatePaymentManager, retried only while the new role's policy is not yet visible."""
    for attempt in range(10):
        try:
            made = control.create_payment_manager(
                name=_manager_name(ctx), authorizerType="AWS_IAM", roleArn=role_arn
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] != "ValidationException" or "role" not in err["Message"].lower() or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 15))
    manager_id = made["paymentManagerId"]
    ctx.on_cleanup(lambda m=manager_id: _drop_manager(control, m))
    status = made.get("status")
    for _ in range(25):
        if status != "CREATING":
            break
        time.sleep(2)
        status = control.get_payment_manager(paymentManagerId=manager_id)["status"]
    assert status == "READY", f"payment manager settled in {status!r}"
    return manager_id, made["paymentManagerArn"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ProcessPayment does not refuse an unmodelled paymentConnectorId member: its validation answer
    for an unknown instrument is the same with and without it, while a bad modelled member is refused.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/APIReference/API_ProcessPayment.html
    """
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    role_name = ctx.unique_name("sim2real-ppc-role-")[:64]
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(_TRUST),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _gone_ok(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="payments", PolicyDocument=json.dumps(_GRANTS))
    ctx.on_cleanup(
        lambda: _gone_ok(lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="payments"), "NoSuchEntity")
    )

    _manager_id, manager_arn = _create_manager(ctx, control, role_arn)
    user_id = ctx.unique_name("sim2real-ppc-user-")
    session = data.create_payment_session(
        paymentManagerArn=manager_arn, expiryTimeInMinutes=15, userId=user_id
    )["paymentSession"]
    session_id = session["paymentSessionId"]
    ctx.on_cleanup(
        lambda: _gone_ok(
            lambda: data.delete_payment_session(
                paymentManagerArn=manager_arn, paymentSessionId=session_id, userId=user_id
            ),
            "ResourceNotFoundException",
        )
    )

    instrument_id = "payment-instrument-" + uuid.uuid4().hex[:15]
    connector_id = "sim2realconnector-" + uuid.uuid4().hex[:10]
    extra: dict = {}

    def add_member(request, **_):
        if extra:
            body = json.loads(request.data)
            body.update(extra)
            request.data = json.dumps(body).encode()
            if "Content-Length" in request.headers:
                del request.headers["Content-Length"]

    data.meta.events.register("before-sign.bedrock-agentcore.ProcessPayment", add_member)

    def pay():
        return data.process_payment(
            userId=user_id,
            paymentManagerArn=manager_arn,
            paymentSessionId=session_id,
            paymentInstrumentId=instrument_id,
            paymentType="MPP",
            paymentInput={
                "mpp": {
                    "version": "1",
                    "wwwAuthenticateHeaders": ['Payment realm="check", amount="0.01", currency="USD"'],
                    "buyerPaysGasFees": False,
                }
            },
            clientToken=uuid.uuid4().hex + uuid.uuid4().hex[:8],
        )

    # Control: the modelled body is judged on its instrument id.
    expected = (
        "ValidationException",
        f"Payment instrument not found: {instrument_id} for the given user and manager.",
    )
    control_answer = _refusal(pay)
    assert control_answer == expected, f"the modelled body answered {control_answer!r}"

    # The same body plus paymentConnectorId gets the identical answer: the member is not read.
    extra["paymentConnectorId"] = connector_id
    with_connector = _refusal(pay)
    assert with_connector == expected, f"the body naming paymentConnectorId answered {with_connector!r}"

    # A modelled member added the same way is read: the added bytes reach the service.
    extra.clear()
    extra["paymentType"] = "NOT_A_PAYMENT_TYPE"
    code, message = _refusal(pay)
    prefix = (
        "1 validation error detected: Value at 'paymentType' failed to satisfy constraint: "
        "Member must satisfy enum value set: ["
    )
    assert code == "ValidationException", f"an overridden paymentType answered code {code!r}"
    assert message.startswith(prefix) and message.endswith("]"), f"an overridden paymentType answered {message!r}"
    allowed = {v.strip() for v in message[len(prefix):-1].split(",")}
    assert "MPP" in allowed and "NOT_A_PAYMENT_TYPE" not in allowed, (
        f"the paymentType enum set in the refusal reads {sorted(allowed)!r}"
    )

    extra.clear()
    assert _refusal(pay) == expected, "the plain body no longer answers as the control did"

    got = data.get_payment_session(paymentManagerArn=manager_arn, paymentSessionId=session_id, userId=user_id)
    assert got["paymentSession"]["paymentSessionId"] == session_id, "the payment session no longer reads back"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
