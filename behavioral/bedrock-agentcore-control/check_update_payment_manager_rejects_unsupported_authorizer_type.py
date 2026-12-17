"""update-payment-manager-rejects-unsupported-authorizer-type."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "update-payment-manager-rejects-unsupported-authorizer-type"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]
# Output pattern of paymentManagerId in the service model.
_MANAGER_ID = re.compile(r"(?:[0-9a-z]-?){1,100}-[0-9a-z]{10}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdatePaymentManager refuses an authorizerType outside CUSTOM_JWT and AWS_IAM and leaves the
    manager as it was, while the same update naming AWS_IAM is applied.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_UpdatePaymentManager.html
    """
    control = ctx.client("bedrock-agentcore-control")
    role_arn = _service_role(ctx)
    name = "".join(ch for ch in ctx.unique_name("sim2realAuthType") if ch.isalnum())[:48]

    created = _create_manager(control, name, role_arn)
    manager_id = created["paymentManagerId"]
    ctx.on_cleanup(lambda: _delete_manager(control, manager_id))
    assert _MANAGER_ID.fullmatch(manager_id), (
        f"paymentManagerId ({len(manager_id)} chars) does not match its modeled pattern"
    )
    _wait_ready(control, manager_id, lambda m: True)

    code, status, message = _refusal(
        lambda: control.update_payment_manager(
            paymentManagerId=manager_id,
            authorizerType="API_KEY",
            description="refused authorizer change",
        )
    )
    assert (code, status) == ("ValidationException", 400), (
        f"authorizerType API_KEY answered {code!r} with HTTP {status!r}, expected ValidationException 400"
    )
    expected = (
        "1 validation error detected: Value 'API_KEY' at 'authorizerType' failed to satisfy "
        "constraint: Member must satisfy enum value set: [AWS_IAM, CUSTOM_JWT]"
    )
    assert message == expected, f"expected message {expected!r}, got {message!r}"

    unchanged = control.get_payment_manager(paymentManagerId=manager_id)
    assert unchanged["authorizerType"] == "AWS_IAM", (
        f"refused update changed authorizerType to {unchanged['authorizerType']!r}"
    )
    assert unchanged.get("description") is None, (
        f"refused update still applied its description {unchanged.get('description')!r}"
    )

    # Legal neighbour: the identical update naming a supported authorizer type is applied.
    control.update_payment_manager(
        paymentManagerId=manager_id,
        authorizerType="AWS_IAM",
        description="accepted authorizer change",
    )
    applied = _wait_ready(
        control, manager_id, lambda m: m.get("description") == "accepted authorizer change"
    )
    assert applied["authorizerType"] == "AWS_IAM", (
        f"accepted update reports authorizerType {applied['authorizerType']!r}, expected 'AWS_IAM'"
    )


def _service_role(ctx):
    iam = ctx.client("iam")
    role_name = ctx.unique_name("sim2real-pm-auth-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    # The service creates, tags and later deletes the manager's workload identity as this role.
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="workload-identity-tagging",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": _WORKLOAD_IDENTITY_ACTIONS, "Resource": "*"}],
        }),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="workload-identity-tagging"),
        "NoSuchEntity",
    ))
    return arn


_WORKLOAD_IDENTITY_ACTIONS = [
    "bedrock-agentcore:CreateWorkloadIdentity",
    "bedrock-agentcore:GetWorkloadIdentity",
    "bedrock-agentcore:DeleteWorkloadIdentity",
    "bedrock-agentcore:TagResource",
    "bedrock-agentcore:UntagResource",
]

# Until the new role's inline policy reaches the service, the create is refused with this
# AccessDeniedException; every other refusal is real and surfaces at once.
_PROPAGATION_PREFIX = "Access denied while creating workload identity"


def _create_manager(control, name, role_arn):
    """Create the manager, retrying only while the new role is not yet visible to the service."""
    for attempt in range(8):
        try:
            return control.create_payment_manager(
                name=name, authorizerType="AWS_IAM", roleArn=role_arn, tags={"sim2real": CHECK}
            )
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "AccessDeniedException" and err.get(
                "Message", ""
            ).startswith(_PROPAGATION_PREFIX)
            if not propagating or attempt == 7:
                raise
            time.sleep(2 ** min(attempt, 3))
    raise AssertionError("unreachable")


def _wait_ready(control, manager_id, predicate, timeout_s=240.0):
    deadline = time.monotonic() + timeout_s
    while True:
        got = control.get_payment_manager(paymentManagerId=manager_id)
        if got["status"] == "READY" and predicate(got):
            return got
        if time.monotonic() > deadline:
            raise AssertionError(f"payment manager not READY as expected: status {got['status']!r}")
        time.sleep(2)


def _delete_manager(control, manager_id, timeout_s=240.0):
    """Delete the manager and wait until a read no longer finds it, so its role outlives it."""
    try:
        control.delete_payment_manager(paymentManagerId=manager_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            status = control.get_payment_manager(paymentManagerId=manager_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"payment manager still present after delete: status {status!r}")
        time.sleep(2)


def _refusal(fn):
    """(code, HTTP status, message) of the error ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _teardown(undo, *not_found):
    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
