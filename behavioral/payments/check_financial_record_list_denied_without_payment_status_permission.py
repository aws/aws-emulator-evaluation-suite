"""financial-record-list-denied-without-payment-status-permission."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "financial-record-list-denied-without-payment-status-permission"
GROUP = "authorization"
SERVICES = ["payments", "iam", "sts"]

_SESSION = "records-reader"
# A token the service never issued: once authorization passes it is refused as a pagination
# error, so the call never returns account data.
_FOREIGN_TOKEN = "Zm9yZWlnbi10b2tlbg"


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


def _refusal(fn) -> tuple[str, str, dict]:
    """The (code, message, body) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""), exc.response
    raise AssertionError(f"expected a refusal, but the call succeeded with keys {sorted(result)!r}")


def _policy(actions: list[str]) -> str:
    return json.dumps(
        {"Version": "2012-10-17",
         "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}]}
    )


def _assume(ctx, sts, role_arn: str) -> dict:
    """Credentials for ``role_arn``, retrying while its new trust policy propagates."""
    delay = 1.0
    for attempt in range(10):
        try:
            return sts.assume_role(RoleArn=role_arn, RoleSessionName=_SESSION)["Credentials"]
        except ClientError as exc:
            left = ctx.time_left()
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9 or (
                left is not None and left < delay + 30
            ):
                raise
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


def _list_until(ctx, client, settled) -> tuple[str, str, dict]:
    """The listing's refusal once ``settled(refusal)`` holds, polled while IAM changes propagate."""
    delay = 1.0
    for attempt in range(10):
        got = _refusal(
            lambda: client.list_financial_records(types=["INVOICE"], nextToken=_FOREIGN_TOKEN)
        )
        left = ctx.time_left()
        if settled(got) or attempt == 9 or (left is not None and left < delay + 30):
            return got
        time.sleep(delay)
        delay = min(delay * 2, 8.0)
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListFinancialRecords needs payments:GetPaymentStatus as well as its own action: without it
    a well-formed call is AccessDeniedException; granting it lets the same call through to the
    pagination-token check.
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    caller = sts.get_caller_identity()
    account = caller["Account"]

    role = ctx.unique_name("records-reader-")
    trust = {"Version": "2012-10-17",
             "Statement": [{"Effect": "Allow", "Principal": {"AWS": caller["Arn"]},
                            "Action": "sts:AssumeRole"}]}
    iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                    Description="Lists financial records",
                    Tags=[{"Key": "purpose", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="records",
                        PolicyDocument=_policy(["payments:ListFinancialRecords"]))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="records"), "NoSuchEntity"))

    creds = _assume(ctx, sts, f"arn:aws:iam::{account}:role/{role}")
    payments = ctx.client("payments", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    session = f"arn:aws:sts::{account}:assumed-role/{role}/{_SESSION}"
    code, message, body = _list_until(
        ctx, payments, lambda got: "payments:GetPaymentStatus" in got[1]
    )
    assert (code, message) == (
        "AccessDeniedException",
        f"User: {session} is not authorized to perform: payments:GetPaymentStatus on resource: "
        f"arn:aws:payments:*:{account}:*:* because no identity-based policy allows the "
        "payments:GetPaymentStatus action",
    ), f"without payments:GetPaymentStatus the listing gave {code!r} {message!r}"
    assert body.get("reason") == "NOT_AUTHORIZED", (
        f"the denial's reason was {body.get('reason')!r}, expected 'NOT_AUTHORIZED'"
    )

    iam.put_role_policy(
        RoleName=role, PolicyName="records",
        PolicyDocument=_policy(["payments:ListFinancialRecords", "payments:GetPaymentStatus"]),
    )
    code, message, body = _list_until(
        ctx, payments, lambda got: got[0] != "AccessDeniedException"
    )
    assert (code, message) == ("ValidationException", "Invalid or expired pagination token"), (
        f"with both permissions the same listing gave {code!r} {message!r}"
    )
    assert body.get("reason") == "INVALID_PAGINATION_TOKEN", (
        f"the refusal's reason was {body.get('reason')!r}, expected 'INVALID_PAGINATION_TOKEN'"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
