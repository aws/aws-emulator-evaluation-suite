"""list-payment-sessions-pages-every-session-once."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-payment-sessions-pages-every-session-once"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore"]

_SESSION_COUNT = 3
_SESSION_ID = re.compile(r"payment-session-[0-9a-zA-Z-]{15}")
_MANAGER_ID = re.compile(r"([0-9a-z]-?){1,100}-[0-9a-z]{10}")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``: only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _alnum(text: str, limit: int) -> str:
    return "".join(ch for ch in text if ch.isalnum())[:limit]


def _manager_role(ctx, iam) -> str:
    """A role the service assumes to provision the manager's workload identity."""
    role_name = ctx.unique_name("sim2real-paypage-")[:64]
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
    grant = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Action": [
                "bedrock-agentcore:CreateWorkloadIdentity",
                "bedrock-agentcore:GetWorkloadIdentity",
                "bedrock-agentcore:TagResource",
            ],
            "Resource": "*",
        }],
    }
    iam.put_role_policy(RoleName=role_name, PolicyName="workload-identity", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="workload-identity"),
        "NoSuchEntity",
    ))
    return arn


def _create_manager(control, name: str, role_arn: str) -> dict:
    """CreatePaymentManager checks the role's permissions at once; retry while IAM propagates them."""
    delay = 2.0
    for attempt in range(10):
        try:
            return control.create_payment_manager(
                name=name, authorizerType="AWS_IAM", roleArn=role_arn, tags={"sim2real": CHECK}
            )
        except ClientError as exc:
            err = exc.response["Error"]
            message = err.get("Message", "")
            propagating = (err["Code"] == "ValidationException" and "permission" in message) or (
                err["Code"] == "AccessDeniedException" and "workload identity" in message
            )
            if not propagating or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _delete_manager(control, manager_id: str) -> None:
    """Delete the manager and wait until GetPaymentManager no longer finds it."""
    try:
        control.delete_payment_manager(paymentManagerId=manager_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 180.0
    while True:
        try:
            status = control.get_payment_manager(paymentManagerId=manager_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETE_FAILED" or time.monotonic() > deadline:
            raise AssertionError(f"payment manager teardown stopped at status {status!r}")
        time.sleep(2.0)


def _wait_ready(control, manager_id: str) -> None:
    deadline = time.monotonic() + 180.0
    while True:
        status = control.get_payment_manager(paymentManagerId=manager_id)["status"]
        if status == "READY":
            return
        if status.endswith("FAILED") or time.monotonic() > deadline:
            raise AssertionError(f"payment manager settled at {status!r}, expected 'READY'")
        time.sleep(2.0)


def _walk(data, manager_arn: str, user_id: str, page_size: int) -> list[list[str]]:
    """Every page of ListPaymentSessions for one user, following nextToken to the end."""
    pages: list[list[str]] = []
    token = None
    for _ in range(12):
        request = {"paymentManagerArn": manager_arn, "userId": user_id, "maxResults": page_size}
        if token:
            request["nextToken"] = token
        answer = data.list_payment_sessions(**request)
        pages.append([s["paymentSessionId"] for s in answer["paymentSessions"]])
        token = answer.get("nextToken")
        if not token:
            return pages
    raise AssertionError(f"ListPaymentSessions still issued a nextToken after 12 pages: {pages!r}")


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """ListPaymentSessions at maxResults=1 hands out a nextToken per page until the last page,
    and the pages together hold each of a user's sessions exactly once.
    """
    data = ctx.client("bedrock-agentcore")
    control = ctx.client("bedrock-agentcore-control")
    iam = ctx.client("iam")

    role_arn = _manager_role(ctx, iam)
    manager = _create_manager(control, _alnum(ctx.unique_name("simrealpaypage"), 48), role_arn)
    manager_id = manager["paymentManagerId"]
    manager_arn = manager["paymentManagerArn"]
    ctx.on_cleanup(lambda: _delete_manager(control, manager_id))
    assert _MANAGER_ID.fullmatch(manager_id), f"paymentManagerId {manager_id!r} is not in the model's form"
    arn_form = rf"arn:aws(-[a-z0-9-]+)?:bedrock-agentcore:{re.escape(ctx.region)}:{ctx.account}:payment-manager/"
    assert re.fullmatch(arn_form + re.escape(manager_id), manager_arn), (
        f"paymentManagerArn {manager_arn!r} is not the payment-manager ARN of {manager_id!r} "
        f"in {ctx.region} and the caller's account"
    )
    _wait_ready(control, manager_id)

    user_id = ctx.unique_name("sim2real-payer-")
    created: list[str] = []
    for _ in range(_SESSION_COUNT):
        session = data.create_payment_session(
            paymentManagerArn=manager_arn, userId=user_id, expiryTimeInMinutes=15
        )["paymentSession"]
        sid = session["paymentSessionId"]
        ctx.on_cleanup(_teardown(
            lambda sid=sid: data.delete_payment_session(
                paymentManagerArn=manager_arn, paymentSessionId=sid, userId=user_id
            ),
            "ResourceNotFoundException",
        ))
        assert _SESSION_ID.fullmatch(sid), f"paymentSessionId {sid!r} is not in the model's form"
        created.append(sid)
    assert len(set(created)) == _SESSION_COUNT, f"CreatePaymentSession minted repeated ids: {created!r}"

    deadline = time.monotonic() + 60.0
    while True:
        pages = _walk(data, manager_arn, user_id, 1)
        seen = [sid for page in pages for sid in page]
        if set(seen) >= set(created) or time.monotonic() > deadline:
            break
        time.sleep(2.0)

    oversized = [page for page in pages if len(page) > 1]
    assert not oversized, f"maxResults=1 pages carried more than one session: {oversized!r}"
    assert len(seen) == len(set(seen)), f"a session appeared on two pages: {pages!r}"
    assert sorted(seen) == sorted(created), (
        f"the pages held {sorted(seen)!r}, expected exactly the created sessions {sorted(created)!r}"
    )

    whole = _walk(data, manager_arn, user_id, 100)
    assert len(whole) == 1 and sorted(whole[0]) == sorted(created), (
        f"one maxResults=100 page should hold all {_SESSION_COUNT} sessions with no nextToken; "
        f"got pages {whole!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
