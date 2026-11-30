"""list-payment-sessions-pages-each-written-session-exactly-once."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-payment-sessions-pages-each-written-session-exactly-once"
GROUP = "pagination"
SERVICES = ["bedrock-agentcore"]

_TRUST = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
}
# The service provisions and tags the manager's workload identity with the role it is handed.
_ROLE_GRANTS = {
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Resource": "*", "Action": [
        "bedrock-agentcore:CreateWorkloadIdentity", "bedrock-agentcore:GetWorkloadIdentity",
        "bedrock-agentcore:TagResource"]}],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _manager_status(control, manager_id):
    try:
        return control.get_payment_manager(paymentManagerId=manager_id)["status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _settle(read, done, *, budget_s, what):
    """Re-read until ``done`` holds; raise naming the last value when the budget runs out."""
    deadline = time.monotonic() + budget_s
    value = read()
    while not done(value):
        if time.monotonic() >= deadline:
            raise AssertionError(f"{what}: not reached in {budget_s:.0f}s, last {value!r}")
        time.sleep(2.0)
        value = read()
    return value


def _retire_manager(control, manager_id):
    """Delete the manager and wait until it reads as gone, so its role outlives it."""
    try:
        control.delete_payment_manager(paymentManagerId=manager_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _settle(lambda: _manager_status(control, manager_id), lambda s: s is None,
            budget_s=240, what="payment manager deletion")


def _open_manager(ctx, control, role_arn):
    name = "sim2realpm" + ctx.unique_name("").replace("-", "")
    delay = 2.0
    for attempt in range(10):
        try:
            made = control.create_payment_manager(
                name=name, authorizerType="AWS_IAM", roleArn=role_arn, tags={"sim2real": CHECK})
            break
        except ClientError as exc:
            # A just-written role policy is not yet visible to the permission check.
            err = exc.response["Error"]
            if attempt == 9:
                raise
            msg = err.get("Message", "")
            if not ("missing the required permission" in msg
                    or msg.startswith("Access denied while creating workload identity")):
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    manager_id = made["paymentManagerId"]
    assert re.fullmatch(r"(?:[0-9a-z]-?){1,100}-[0-9a-z]{10}", manager_id), (
        f"CreatePaymentManager returned a {len(manager_id)}-character paymentManagerId outside "
        "the lowercase name-hyphen-10-character form"
    )
    ctx.on_cleanup(lambda mid=manager_id: _retire_manager(control, mid))
    arn_form = (rf"arn:aws[a-z0-9-]*:bedrock-agentcore:{re.escape(ctx.region)}:"
                rf"{re.escape(ctx.account)}:payment-manager/{re.escape(manager_id)}")
    assert re.fullmatch(arn_form, made["paymentManagerArn"]), (
        "CreatePaymentManager returned a paymentManagerArn that is not this Region's and "
        "account's payment-manager ARN for the returned id"
    )
    status = _settle(lambda: _manager_status(control, manager_id),
                     lambda s: s not in ("CREATING", "PENDING"), budget_s=180,
                     what="payment manager ready")
    assert status == "READY", f"the payment manager settled in {status!r}, expected 'READY'"
    return made["paymentManagerArn"]


def _pages(data, manager_arn, user_id, size):
    """Every page ListPaymentSessions returns at ``size``, following nextToken to the end."""
    out = []
    token = None
    for _ in range(25):
        args = {"paymentManagerArn": manager_arn, "userId": user_id, "maxResults": size}
        if token:
            args["nextToken"] = token
        resp = data.list_payment_sessions(**args)
        out.append(resp["paymentSessions"])
        token = resp.get("nextToken")
        if not token:
            return out
    raise AssertionError(f"ListPaymentSessions still paging after 25 pages ({len(out)} read)")


def _ids(pages):
    return [s["paymentSessionId"] for page in pages for s in page]


@tags("axis:happy-path", "cap:c2", "concern:data-plane", "dp:api", "plane:data")
def run(ctx) -> None:
    """Payment sessions written for one user appear in ListPaymentSessions, paging one at a time
    yields each exactly once with its expiry, and a deleted session drops out of the listing.
    """
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")
    data = ctx.client("bedrock-agentcore")

    role_name = ctx.unique_name("sim2real-pmsess-")
    role_arn = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=json.dumps(_TRUST),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role_name, PolicyName="identity",
                        PolicyDocument=json.dumps(_ROLE_GRANTS))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="identity"), "NoSuchEntity"))
    manager_arn = _open_manager(ctx, control, role_arn)

    user_id = ctx.unique_name("shopper-")
    assert _ids(_pages(data, manager_arn, user_id, 10)) == [], "a new manager already lists sessions"

    expiries = {}
    for minutes in (15, 30, 45):
        made = data.create_payment_session(
            paymentManagerArn=manager_arn, userId=user_id, expiryTimeInMinutes=minutes,
        )["paymentSession"]
        sid = made["paymentSessionId"]
        assert re.fullmatch(r"payment-session-[0-9a-zA-Z-]{15}", sid), (
            f"CreatePaymentSession returned a {len(sid)}-character paymentSessionId, expected "
            "'payment-session-' and 15 letters, digits or hyphens"
        )
        ctx.on_cleanup(_teardown(
            lambda s=sid: data.delete_payment_session(
                paymentManagerArn=manager_arn, paymentSessionId=s, userId=user_id),
            "ResourceNotFoundException"))
        expiries[sid] = minutes

    whole = _settle(lambda: _ids(_pages(data, manager_arn, user_id, 10)),
                    lambda ids: set(expiries) <= set(ids), budget_s=60,
                    what="all three sessions listed")
    assert sorted(whole) == sorted(expiries), (
        f"ListPaymentSessions returned {len(whole)} id(s), expected exactly the 3 written; "
        f"missing {len(set(expiries) - set(whole))}, extra {len(set(whole) - set(expiries))}"
    )

    singles = _pages(data, manager_arn, user_id, 1)
    assert all(len(p) <= 1 for p in singles), (
        f"maxResults=1 returned page sizes {[len(p) for p in singles]!r}"
    )
    paged = _ids(singles)
    assert sorted(paged) == sorted(expiries) and len(paged) == 3, (
        f"paging one session at a time yielded {len(paged)} id(s) ({len(set(paged))} distinct), "
        "expected each of the 3 written sessions exactly once"
    )
    for page in singles:
        for summary in page:
            want = expiries[summary["paymentSessionId"]]
            assert summary["expiryTimeInMinutes"] == want, (
                f"a listed session reports expiryTimeInMinutes {summary['expiryTimeInMinutes']!r}, "
                f"expected {want}"
            )
            assert summary["userId"] == user_id, (
                f"a listed session reports userId {summary['userId']!r}, expected {user_id!r}"
            )

    dropped = min(expiries, key=expiries.get)
    data.delete_payment_session(paymentManagerArn=manager_arn, paymentSessionId=dropped,
                                userId=user_id)
    kept = sorted(s for s in expiries if s != dropped)
    after = _settle(lambda: sorted(_ids(_pages(data, manager_arn, user_id, 1))),
                    lambda ids: dropped not in ids, budget_s=60,
                    what="deleted session leaves the listing")
    assert after == kept, (
        f"after one delete the listing held {len(after)} id(s), expected the other 2 "
        f"({'match' if set(after) == set(kept) else 'mismatch'})"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
