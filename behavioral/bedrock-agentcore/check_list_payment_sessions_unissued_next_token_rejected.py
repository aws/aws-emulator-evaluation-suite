"""list-payment-sessions-unissued-next-token-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-payment-sessions-unissued-next-token-rejected"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore"]

# Matches the modelled nextToken pattern, but ListPaymentSessions never issued it.
_FORGED_TOKEN = "c2ltMnJlYWwtcGF5bWVudC10b2tlbi1mb3JnZWQ"
_FORGED_MESSAGE = (
    "The request failed a data-layer precondition. Please check your input parameters."
)


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {result!r}")


def _swallow(undo, *gone: str):
    """A teardown that treats only the resource's own not-found codes as already deleted."""
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return run_undo


def _manager_gone(control, manager_id: str):
    """Delete the payment manager and wait for its not-found, so its role outlives it."""
    def undo() -> None:
        try:
            control.delete_payment_manager(paymentManagerId=manager_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            try:
                control.get_payment_manager(paymentManagerId=manager_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            time.sleep(2)
        raise AssertionError("payment manager still readable 180s after its delete")
    return undo


def _service_role(ctx, iam) -> str:
    role = ctx.unique_name("sim2real-acpay-tok-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
        "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_swallow(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    # The service provisions the manager's workload identity with this role.
    iam.put_role_policy(
        RoleName=role, PolicyName="workload-identity",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow",
            "Action": ["bedrock-agentcore:CreateWorkloadIdentity",
                       "bedrock-agentcore:GetWorkloadIdentity",
                       "bedrock-agentcore:TagResource"],
            "Resource": "*"}]}),
    )
    ctx.on_cleanup(_swallow(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="workload-identity"),
        "NoSuchEntity"))
    return arn


def _ready_manager(ctx, control, role_arn: str) -> str:
    name = "simrealpaytok" + ctx.unique_name("").replace("-", "")[-20:]
    for attempt in range(10):
        try:
            made = control.create_payment_manager(
                name=name, authorizerType="AWS_IAM", roleArn=role_arn, tags={"sim2real": CHECK}
            )
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A role created moments ago may not yet show its permissions to the service.
            propagating = (
                err["Code"] == "ValidationException"
                and "missing the required permission" in err.get("Message", "")
            ) or (
                err["Code"] == "AccessDeniedException"
                and "while creating workload identity" in err.get("Message", "")
            )
            if not propagating:
                raise
            time.sleep(min(2 ** attempt, 20))
    else:
        raise AssertionError("CreatePaymentManager kept reporting the role's permission as missing")
    manager_id = made["paymentManagerId"]
    ctx.on_cleanup(_manager_gone(control, manager_id))
    deadline = time.monotonic() + 180
    while True:
        status = control.get_payment_manager(paymentManagerId=manager_id)["status"]
        if status != "CREATING" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status == "READY", f"payment manager settled in {status!r}, expected 'READY'"
    return made["paymentManagerArn"]


@tags("axis:rejection", "cap:c2", "concern:data-plane", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListPaymentSessions follows the nextToken it issued to a user's other session and refuses
    a token it never issued, while the issued token still works after the refusal.
    """
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")
    iam = ctx.client("iam")

    manager_arn = _ready_manager(ctx, control, _service_role(ctx, iam))
    user = ctx.unique_name("sim2real-payer-")
    sessions = set()
    for _ in range(2):
        sid = data.create_payment_session(
            paymentManagerArn=manager_arn, userId=user, expiryTimeInMinutes=15
        )["paymentSession"]["paymentSessionId"]
        ctx.on_cleanup(_swallow(
            lambda s=sid: data.delete_payment_session(
                paymentManagerArn=manager_arn, paymentSessionId=s, userId=user),
            "ResourceNotFoundException"))
        sessions.add(sid)

    def walk() -> tuple[dict, list[str]]:
        """The first one-session page and every id a nextToken walk from it reaches."""
        page = data.list_payment_sessions(paymentManagerArn=manager_arn, userId=user, maxResults=1)
        head, seen = page, [s["paymentSessionId"] for s in page["paymentSessions"]]
        for _ in range(5):
            if not page.get("nextToken"):
                break
            page = data.list_payment_sessions(
                paymentManagerArn=manager_arn, userId=user, maxResults=1,
                nextToken=page["nextToken"],
            )
            seen += [s["paymentSessionId"] for s in page["paymentSessions"]]
        return head, seen

    deadline = time.monotonic() + 60
    while True:
        first, seen = walk()
        if sessions <= set(seen) or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert sorted(seen) == sorted(sessions), (
        f"a one-per-page walk reached {len(seen)} session(s), {len(set(seen) & sessions)} of "
        "the user's two, expected exactly those two"
    )
    first_ids = [s["paymentSessionId"] for s in first["paymentSessions"]]
    issued = first.get("nextToken")
    assert len(first_ids) == 1 and first_ids[0] in sessions, (
        f"maxResults=1 returned {first_ids!r}; expected one of the user's two sessions"
    )
    assert issued, "a first page holding one of two sessions carried no nextToken"

    code, message = _refusal(
        lambda: data.list_payment_sessions(
            paymentManagerArn=manager_arn, userId=user, maxResults=1, nextToken=_FORGED_TOKEN
        )
    )
    assert (code, message) == ("ValidationException", _FORGED_MESSAGE), (
        f"an unissued nextToken was answered {code!r} {message!r}, expected "
        f"'ValidationException' {_FORGED_MESSAGE!r}"
    )

    second = data.list_payment_sessions(
        paymentManagerArn=manager_arn, userId=user, maxResults=1, nextToken=issued
    )
    second_ids = [s["paymentSessionId"] for s in second["paymentSessions"]]
    assert second_ids == sorted(sessions - set(first_ids)), (
        f"the issued token led to {second_ids!r}; expected the user's other session"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
