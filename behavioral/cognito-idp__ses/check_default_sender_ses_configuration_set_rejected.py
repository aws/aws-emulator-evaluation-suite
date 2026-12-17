"""default-sender-ses-configuration-set-rejected."""
from __future__ import annotations

import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "default-sender-ses-configuration-set-rejected"
GROUP = "email-sender"
SERVICES = ["cognito-idp", "ses"]

_SET_REFUSAL = (
    "InvalidParameterException",
    "Cannot configure SES configuration set for default email configuration",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in not_found:
                raise

    return go


def _refused(fn) -> tuple[str, str]:
    """``(code, message)`` of the refusal ``fn`` meets; a call that succeeds raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _email_config(idp, pool_id: str) -> dict:
    return idp.describe_user_pool(UserPoolId=pool_id)["UserPool"].get("EmailConfiguration", {})


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Cognito's default sender takes no SES configuration set: one that exists in SES is refused just
    like an unknown name, and the pool and the set both stay as they were.

    Reference: https://docs.aws.amazon.com/cognito-user-identity-pools/latest/APIReference/API_EmailConfigurationType.html
    """
    ses = ctx.client("ses")
    idp = ctx.client("cognito-idp")

    set_name = ctx.unique_name("sim2real-xsvc-poolset-")
    ses.create_configuration_set(ConfigurationSet={"Name": set_name})
    ctx.on_cleanup(
        _teardown(
            lambda: ses.delete_configuration_set(ConfigurationSetName=set_name),
            "ConfigurationSetDoesNotExist",
        )
    )
    described = ses.describe_configuration_set(ConfigurationSetName=set_name)["ConfigurationSet"]
    assert described["Name"] == set_name, f"SES describes the new set as {described!r}"

    pool_id = idp.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-poolset-"),
        EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT"},
        UserPoolTags={"sim2real": CHECK},
    )["UserPool"]["Id"]
    ctx.on_cleanup(
        _teardown(lambda: idp.delete_user_pool(UserPoolId=pool_id), "ResourceNotFoundException")
    )
    assert re.fullmatch(rf"{re.escape(ctx.region)}_[A-Za-z0-9]+", pool_id), (
        f"CreateUserPool returned a pool id of an unexpected form: {pool_id!r}"
    )
    config = _email_config(idp, pool_id)
    assert config == {"EmailSendingAccount": "COGNITO_DEFAULT"}, (
        f"the control pool reads back the email configuration {config!r}"
    )

    for label, name in (("existing", set_name), ("unknown", f"{set_name}-absent")):
        got = _refused(
            lambda n=name: idp.update_user_pool(
                UserPoolId=pool_id,
                EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT", "ConfigurationSet": n},
            )
        )
        assert got == _SET_REFUSAL, f"an {label} configuration set on the default sender answered {got!r}"

    config = _email_config(idp, pool_id)
    assert config == {"EmailSendingAccount": "COGNITO_DEFAULT"}, (
        f"after the refused updates the pool reads back {config!r}"
    )
    still = ses.describe_configuration_set(ConfigurationSetName=set_name)["ConfigurationSet"]
    assert still["Name"] == set_name, f"SES describes the set after the refusals as {still!r}"

    # Restore beat: the identical update without the configuration set is accepted.
    idp.update_user_pool(UserPoolId=pool_id, EmailConfiguration={"EmailSendingAccount": "COGNITO_DEFAULT"})
    config = _email_config(idp, pool_id)
    assert config == {"EmailSendingAccount": "COGNITO_DEFAULT"}, (
        f"the update without a configuration set reads back {config!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
