"""verification-email-template-is-kept-under-the-default-email-account."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "verification-email-template-is-kept-under-the-default-email-account"
GROUP = "message-templates"
SERVICES = ["cognito-idp"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; it returns quietly only on the resource's not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _template_view(pool: dict) -> tuple:
    """The structured template, the legacy message and subject, and the sending account."""
    return (pool.get("VerificationMessageTemplate"), pool.get("EmailVerificationMessage"),
            pool.get("EmailVerificationSubject"),
            (pool.get("EmailConfiguration") or {}).get("EmailSendingAccount"))


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:representation", "dp:api",
      "plane:control", "plane:data")
def run(ctx) -> None:
    """A user pool on COGNITO_DEFAULT email keeps a custom code template, mirrors it into the legacy
    EmailVerificationMessage and subject, keeps a replacement, and still emails sign-up codes.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_VerificationMessageTemplateType.html
    """
    idp = ctx.client("cognito-idp")
    marker = ctx.unique_name("ref-")
    first = {"DefaultEmailOption": "CONFIRM_WITH_CODE",
             "EmailMessage": f"Code {{####}} for {marker}",
             "EmailSubject": f"Your code {marker}"}
    created = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-vtemplate-"),
        EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT"},
        AutoVerifiedAttributes=["email"],
        VerificationMessageTemplate=first,
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]
    pool_id = created["Id"]
    ctx.on_cleanup(_teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id),
                             "ResourceNotFoundException"))
    assert len(pool_id) <= 55 and re.fullmatch(rf"{re.escape(ctx.region)}_[0-9a-zA-Z]+", pool_id), (
        f"CreateUserPool answered a pool id of {len(pool_id)} characters, not <region>_<alphanumerics>"
    )
    expected = (first, first["EmailMessage"], first["EmailSubject"], "COGNITO_DEFAULT")
    assert _template_view(created) == expected, (
        f"CreateUserPool answered template fields {_template_view(created)!r}, expected {expected!r}"
    )
    read = _template_view(idp.describe_user_pool(UserPoolId=pool_id)["UserPool"])
    assert read == expected, f"DescribeUserPool read {read!r}, expected {expected!r}"

    second = {"DefaultEmailOption": "CONFIRM_WITH_CODE",
              "EmailMessage": f"Use {{####}} to finish joining {marker}",
              "EmailSubject": f"Finish joining {marker}"}
    idp.update_user_pool(
        UserPoolId=pool_id,
        EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT"},
        AutoVerifiedAttributes=["email"],
        VerificationMessageTemplate=second,
    )
    expected = (second, second["EmailMessage"], second["EmailSubject"], "COGNITO_DEFAULT")
    read = _template_view(idp.describe_user_pool(UserPoolId=pool_id)["UserPool"])
    assert read == expected, f"after UpdateUserPool the pool reads {read!r}, expected {expected!r}"

    client_id = idp.create_user_pool_client(
        UserPoolId=pool_id, ClientName="template-app",
        ExplicitAuthFlows=["ALLOW_USER_PASSWORD_AUTH", "ALLOW_REFRESH_TOKEN_AUTH"],
    )["UserPoolClient"]["ClientId"]
    assert re.fullmatch(r"[\w+]{1,128}", client_id), (
        f"CreateUserPoolClient answered a client id of {len(client_id)} characters off [\\w+]{{1,128}}"
    )
    signed = idp.sign_up(ClientId=client_id, Username="template-reader",
                         Password="Template-Reader-1!",
                         UserAttributes=[{"Name": "email", "Value": "reader@example.com"}])
    delivery = signed.get("CodeDeliveryDetails") or {}
    assert (delivery.get("DeliveryMedium"), delivery.get("AttributeName")) == ("EMAIL", "email"), (
        f"SignUp in the templated pool delivered {delivery!r}, expected an EMAIL code"
    )
    status = idp.admin_get_user(UserPoolId=pool_id, Username="template-reader")["UserStatus"]
    assert status == "UNCONFIRMED", f"the new sign-up reads {status!r}, expected UNCONFIRMED"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
