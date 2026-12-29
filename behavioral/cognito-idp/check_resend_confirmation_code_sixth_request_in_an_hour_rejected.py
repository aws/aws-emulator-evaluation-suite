"""resend-confirmation-code-sixth-request-in-an-hour-rejected."""
from __future__ import annotations

from botocore.config import Config
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resend-confirmation-code-sixth-request-in-an-hour-rejected"
GROUP = "sign-up-confirmation-limits"
SERVICES = ["cognito-idp"]

_HOURLY_RESENDS = 5
_SECRET = "Qy7!rTm3#Lw9pXe2"
_TAGS = {"sim2real": CHECK}
_CAPPED = ("LimitExceededException", "Attempt limit exceeded, please try after some time.")


def _refused(call) -> tuple[str, str]:
    """``(code, message)`` from the ClientError ``call`` raises; a success fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"the request was expected to be refused, but it returned {answer!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delivered_by(answer: dict) -> tuple:
    details = answer["CodeDeliveryDetails"]
    return details["DeliveryMedium"], details["AttributeName"]


def _sign_up(user_calls, client_id: str, username: str, mailbox: str) -> None:
    signed = user_calls.sign_up(
        ClientId=client_id, Username=username, Password=_SECRET,
        UserAttributes=[{"Name": "email", "Value": mailbox}],
    )
    assert signed["UserConfirmed"] is False, f"{username!r} signed up confirmed: {signed!r}"


def _status(idp, pool_id: str, username: str) -> str:
    return idp.admin_get_user(UserPoolId=pool_id, Username=username)["UserStatus"]


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """An unconfirmed user gets five ResendConfirmationCode requests an hour; the sixth answers
    LimitExceededException and leaves the user unconfirmed, while a second user is still served.

    Reference: https://docs.aws.amazon.com/cognito/latest/developerguide/quotas.html
    """
    idp = ctx.client("cognito-idp")
    # The cap answers LimitExceededException, which the SDK would otherwise retry as a throttle.
    user_calls = ctx.client("cognito-idp", config=Config(retries={"total_max_attempts": 1}))
    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-resend-cap-"),
        AutoVerifiedAttributes=["email"],
        EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT"},
        DeletionProtection="INACTIVE",
        UserPoolTags=_TAGS,
    )["UserPool"]["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id,
        ClientName="sim2real-resend-cap-app",
        ExplicitAuthFlows=["ALLOW_USER_SRP_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]

    capped = ctx.unique_name("sim2real-capped-")
    sibling = ctx.unique_name("sim2real-sibling-")
    # Both users share one mailbox, so the cap is shown to follow the user, not the address.
    mailbox = f"success+{capped}@simulator.amazonses.com"
    _sign_up(user_calls, client_id, capped, mailbox)

    accepted = []
    refusal = None
    # Stop at the first refusal: one request past the documented hourly count is enough.
    for _ in range(_HOURLY_RESENDS + 1):
        try:
            answer = user_calls.resend_confirmation_code(ClientId=client_id, Username=capped)
        except ClientError as exc:
            refusal = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            break
        accepted.append(_delivered_by(answer))
    assert accepted == [("EMAIL", "email")] * _HOURLY_RESENDS, (
        f"before the refusal {len(accepted)} resend(s) were served, by {accepted!r}; "
        f"the refusal was {refusal!r}"
    )
    assert refusal == _CAPPED, f"resend number {_HOURLY_RESENDS + 1} answered {refusal!r}"

    again = _refused(
        lambda: user_calls.resend_confirmation_code(ClientId=client_id, Username=capped)
    )
    assert again == _CAPPED, f"a further resend for the capped user answered {again!r}"
    capped_status = _status(idp, pool_id, capped)
    assert capped_status == "UNCONFIRMED", f"the capped user reads back {capped_status!r}"

    _sign_up(user_calls, client_id, sibling, mailbox)
    served = _delivered_by(
        user_calls.resend_confirmation_code(ClientId=client_id, Username=sibling)
    )
    assert served == ("EMAIL", "email"), f"the second user's resend was delivered by {served!r}"
    sibling_status = _status(idp, pool_id, sibling)
    assert sibling_status == "UNCONFIRMED", f"the second user reads back {sibling_status!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
