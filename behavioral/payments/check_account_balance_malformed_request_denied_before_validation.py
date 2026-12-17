"""account-balance-malformed-request-denied-before-validation."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "account-balance-malformed-request-denied-before-validation"
GROUP = "authorization"
SERVICES = ["payments", "iam", "sts"]

_SESSION = "balance-reader"
_NEVER_ISSUED = "YmFsYW5jZS1wYWdl"
_ENUM_FIELD = [{"name": "balanceType", "message": "Member must satisfy enum value set: "
                "[INVOICES_PAST_DUE, OUTSTANDING_CREDIT_MEMOS, INVOICES_DUE]"}]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises, except on ``not_found``."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple[str, str, dict]:
    """``fn``'s refusal as (code, message, response); a call that succeeds raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""), exc.response
    raise AssertionError(f"the call was expected to be refused but returned {sorted(result)!r}")


def _assume(ctx, sts, role_arn: str) -> dict:
    """Credentials for ``role_arn``, retrying with backoff while its trust policy propagates."""
    pause = 1.0
    for attempt in range(10):
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
        except ClientError as exc:
            left = ctx.time_left()
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9 or (
                left is not None and left < pause + 30
            ):
                raise
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


def _once_granted(ctx, fn) -> tuple[str, str, dict]:
    """``fn``'s refusal once a newly granted permission is in effect; at most 10 tries."""
    pause = 1.0
    for attempt in range(10):
        got = _refused(fn)
        left = ctx.time_left()
        if got[0] != "AccessDeniedException" or attempt == 9 or (
            left is not None and left < pause + 30
        ):
            return got
        time.sleep(pause)
        pause = min(pause * 2, 8.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GetAccountBalance authorizes before it validates: with no payments permission a request
    naming an unknown balance type is AccessDeniedException like a well-formed one; once granted,
    the same requests are refused for the bad balance type and the unissued token.
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    me = sts.get_caller_identity()
    account = me["Account"]

    role = ctx.unique_name("balance-reader-")
    trust = json.dumps({"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Principal": {"AWS": me["Arn"]}, "Action": "sts:AssumeRole"}]})
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=trust,
                    Description="Reads one account balance",
                    Tags=[{"Key": "purpose", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    creds = _assume(ctx, sts, f"arn:aws:iam::{account}:role/{role}")
    payments = ctx.client("payments", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    def malformed():
        return payments.get_account_balance(balanceType="INVOICES_OVERDUE")

    def well_formed():
        return payments.get_account_balance(balanceType="INVOICES_DUE", nextToken=_NEVER_ISSUED)

    denial = (
        "AccessDeniedException",
        f"User: arn:aws:sts::{account}:assumed-role/{role}/{_SESSION} is not authorized to perform: "
        f"payments:GetAccountBalance on resource: arn:aws:payments:*:{account}:*:* because no "
        "identity-based policy allows the payments:GetAccountBalance action",
    )
    for label, call in (("an unknown balance type", malformed), ("a well-formed request", well_formed)):
        code, message, body = _refused(call)
        assert (code, message) == denial, f"{label} with no permission gave {code!r} {message!r}"
        assert body.get("reason") == "NOT_AUTHORIZED", (
            f"{label} was denied with reason {body.get('reason')!r}, expected 'NOT_AUTHORIZED'"
        )

    iam.put_role_policy(
        RoleName=role, PolicyName="balance",
        PolicyDocument=json.dumps({"Version": "2012-10-17", "Statement": [{
            "Effect": "Allow", "Resource": "*",
            "Action": ["payments:GetAccountBalance", "payments:GetPaymentStatus"]}]}),
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="balance"), "NoSuchEntity"))

    code, message, body = _once_granted(ctx, malformed)
    assert (code, message) == ("ValidationException", "1 validation error(s) detected"), (
        f"once granted, an unknown balance type gave {code!r} {message!r}"
    )
    assert (body.get("reason"), body.get("fieldList")) == ("FIELD_VALIDATION_FAILED", _ENUM_FIELD), (
        f"the validation refusal carried {body.get('reason')!r} {body.get('fieldList')!r}"
    )

    code, message, body = _once_granted(ctx, well_formed)
    assert (code, message) == ("ValidationException", "Invalid or expired pagination token"), (
        f"once granted, a token the service never issued gave {code!r} {message!r}"
    )
    assert body.get("reason") == "INVALID_PAGINATION_TOKEN", (
        f"the token refusal carried reason {body.get('reason')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
