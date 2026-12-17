"""process-payment-explicit-deny-in-management-policy-overrides-allow."""
from __future__ import annotations

import json
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "process-payment-explicit-deny-in-management-policy-overrides-allow"
GROUP = "error-semantics"
SERVICES = ["bedrock-agentcore", "iam"]

_SESSION = "payments-operator"
_DENIED = ("AccessDenied", "AccessDeniedException")


def _drop(fn, *gone: str) -> None:
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in gone:
            raise


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError fn raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until_allowed(fn, what: str):
    """fn() once IAM lets it through; a denial is waited out with bounded backoff."""
    last = None
    for attempt in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in _DENIED:
                raise
            last = exc.response["Error"].get("Message", "")
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"{what} stayed denied after 10 attempts: {last!r}")


def _refusal_past_iam(fn, what: str) -> tuple[str, str]:
    """(code, message) of the first refusal that is not an IAM denial, waiting one out."""
    last = None
    for attempt in range(10):
        code, message = _refusal(fn)
        # Right after a role policy change the session can briefly be refused as unrecognized.
        if code not in _DENIED + ("UnrecognizedClientException",):
            return code, message
        last = message
        time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"{what} stayed denied after 10 attempts: {last!r}")


def _wait_manager(control, manager_id: str, want: str | None) -> None:
    """Poll the payment manager until its status is want, or until it is gone when want is None."""
    deadline = time.monotonic() + 300
    status = None
    while time.monotonic() < deadline:
        try:
            status = control.get_payment_manager(paymentManagerId=manager_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException" and want is None:
                return
            raise
        if status == want:
            return
        if status.endswith("FAILED"):
            raise AssertionError(f"payment manager reached {status}, waiting for {want}")
        time.sleep(2)
    raise AssertionError(f"payment manager still {status!r} after 300 s, waiting for {want}")


def _delete_manager(control, manager_id: str) -> None:
    try:
        control.delete_payment_manager(paymentManagerId=manager_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _wait_manager(control, manager_id, None)


def _service_role(ctx, iam, partition: str, manager_name: str) -> str:
    """The role the payment manager runs as, with the documented base permissions."""
    name = ctx.unique_name("sim2real-xsvc-paysvc-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnLike": {"aws:SourceArn": (
                    f"arn:{partition}:bedrock-agentcore:{ctx.region}:{ctx.account}"
                    f":payment-manager/{manager_name}-*")},
            },
        }],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    base = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": [
                "bedrock-agentcore:CreateWorkloadIdentity",
                "bedrock-agentcore:DeleteWorkloadIdentity",
                "bedrock-agentcore:GetWorkloadAccessToken",
                "bedrock-agentcore:GetResourcePaymentToken",
                "bedrock-agentcore:CreatePaymentCredentialProvider",
                "bedrock-agentcore:GetPaymentCredentialProvider",
                "bedrock-agentcore:TagResource",
            ],
            "Resource": f"arn:{partition}:bedrock-agentcore:{ctx.region}:{ctx.account}:*",
        }],
    }
    iam.put_role_policy(RoleName=name, PolicyName="base", PolicyDocument=json.dumps(base))
    ctx.on_cleanup(lambda: _drop(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="base"), "NoSuchEntity"))
    return arn


def _create_manager(control, name: str, role_arn: str) -> dict:
    """CreatePaymentManager, retrying while the new service role's trust propagates."""
    last = None
    for attempt in range(10):
        try:
            return control.create_payment_manager(
                name=name, authorizerType="AWS_IAM", roleArn=role_arn,
                tags={"sim2real": CHECK},
            )
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("ValidationException",) + _DENIED:
                raise
            last = exc.response["Error"].get("Message", "")
            time.sleep(min(2 ** attempt, 10))
    raise AssertionError(f"CreatePaymentManager kept refusing the new role: {last!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:data", "dp:api")
def run(ctx) -> None:
    """A role holding both the payment-execution grant and the management policy's explicit Deny is
    refused ProcessPayment though it manages sessions; once the Deny is removed the same call passes IAM.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/devguide/payments-iam-roles.html
    """
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")
    agentcore = ctx.client("bedrock-agentcore")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    managers = f"arn:{partition}:bedrock-agentcore:*:{ctx.account}:payment-manager/*"

    manager_name = "sim2realpm" + uuid.uuid4().hex[:20]
    service_role = _service_role(ctx, iam, partition, manager_name)
    manager = _create_manager(control, manager_name, service_role)
    manager_id, manager_arn = manager["paymentManagerId"], manager["paymentManagerArn"]
    ctx.on_cleanup(lambda: _delete_manager(control, manager_id))
    _wait_manager(control, manager_id, "READY")

    operator_name = ctx.unique_name("sim2real-xsvc-payop-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
                       "Action": "sts:AssumeRole"}],
    }
    operator_arn = iam.create_role(
        RoleName=operator_name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop(lambda: iam.delete_role(RoleName=operator_name), "NoSuchEntity"))
    execution = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow",
                       "Action": ["bedrock-agentcore:ProcessPayment",
                                  "bedrock-agentcore:GetPaymentSession"],
                       "Resource": managers}],
    }
    management = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow",
             "Action": ["bedrock-agentcore:CreatePaymentSession",
                        "bedrock-agentcore:GetPaymentSession",
                        "bedrock-agentcore:DeletePaymentSession"],
             "Resource": managers},
            {"Effect": "Deny", "Action": "bedrock-agentcore:ProcessPayment", "Resource": "*"},
        ],
    }
    for policy_name, doc in (("execution", execution), ("management", management)):
        iam.put_role_policy(RoleName=operator_name, PolicyName=policy_name,
                            PolicyDocument=json.dumps(doc))
        ctx.on_cleanup(lambda p=policy_name: _drop(
            lambda: iam.delete_role_policy(RoleName=operator_name, PolicyName=p), "NoSuchEntity"))

    sts = ctx.client("sts")
    creds = _until_allowed(
        lambda: sts.assume_role(RoleArn=operator_arn, RoleSessionName=_SESSION)["Credentials"],
        "AssumeRole of the operator role")
    operator = ctx.client("bedrock-agentcore", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    user_id = ctx.unique_name("sim2real-payer-")
    # Only the management document grants CreatePaymentSession, so this success proves the
    # document holding the Deny is in effect before ProcessPayment is graded.
    session = _until_allowed(lambda: operator.create_payment_session(
        paymentManagerArn=manager_arn, expiryTimeInMinutes=15, userId=user_id,
    ), "CreatePaymentSession under the management policy")["paymentSession"]
    session_id = session["paymentSessionId"]
    ctx.on_cleanup(lambda: _drop(lambda: agentcore.delete_payment_session(
        paymentManagerArn=manager_arn, paymentSessionId=session_id, userId=user_id,
    ), "ResourceNotFoundException"))
    read = agentcore.get_payment_session(paymentManagerArn=manager_arn,
                                         paymentSessionId=session_id, userId=user_id)
    assert read["paymentSession"]["paymentSessionId"] == session_id, (
        f"GetPaymentSession returned {read['paymentSession'].get('paymentSessionId')!r}"
    )

    instrument_id = "payment-instrument-" + uuid.uuid4().hex[:15]

    def process():
        return operator.process_payment(
            paymentManagerArn=manager_arn, paymentSessionId=session_id,
            paymentInstrumentId=instrument_id, paymentType="CRYPTO_X402",
            paymentInput={"cryptoX402": {"version": "1", "payload": {}}}, userId=user_id,
        )

    code, message = _refusal(process)
    expected = (
        f"User: arn:{partition}:sts::{ctx.account}:assumed-role/{operator_name}/{_SESSION} "
        f"is not authorized to perform: bedrock-agentcore:ProcessPayment on resource: "
        f"{manager_arn} with an explicit deny in an identity-based policy"
    )
    assert (code, message) == ("AccessDeniedException", expected), (
        f"expected AccessDeniedException {expected!r}, got {code!r} {message!r}"
    )

    iam.delete_role_policy(RoleName=operator_name, PolicyName="management")
    remaining = iam.list_role_policies(RoleName=operator_name)["PolicyNames"]
    assert remaining == ["execution"], f"inline policies after removing the Deny: {remaining!r}"

    code, message = _refusal_past_iam(process, "ProcessPayment after the Deny was removed")
    passed_iam = (
        "ValidationException",
        f"Payment instrument not found: {instrument_id} for the given user and manager.",
    )
    assert (code, message) == passed_iam, (
        f"with only the execution grant the call should reach the payment instrument lookup; "
        f"got {code!r} {message!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
