"""identity-default-configuration-set-is-replaced-not-accumulated."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "identity-default-configuration-set-is-replaced-not-accumulated"
GROUP = "identity"
SERVICES = ["sesv2"]


def _drop(undo, *gone_codes):
    """A cleanup that raises on every failure except the resource already being gone."""

    def go() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return go


def _refused(call) -> tuple[str, str]:
    """(code, message) of the refusal; success fails the check with what came back."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was accepted although it should be refused: {answer!r}")


def _default_set_becomes(sesv2, identity: str, wanted, *, budget_s: float = 30.0):
    """Poll GetEmailIdentity until its ConfigurationSetName equals ``wanted`` (None for unset)."""
    deadline = time.monotonic() + budget_s
    while True:
        seen = sesv2.get_email_identity(EmailIdentity=identity).get("ConfigurationSetName")
        if seen == wanted:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"identity default configuration set stayed {seen!r}, expected {wanted!r}"
            )
        time.sleep(1)


@tags(
    "axis:happy-path",
    "cap:c1",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A second default configuration set assigned to an identity is the one it reads back; deleting
    the displaced set leaves that default in place, and the deleted name cannot be assigned again.
    """
    sesv2 = ctx.client("sesv2")
    label = [{"Key": "sim2real", "Value": CHECK}]
    identity = f"{ctx.unique_name('sim2real-dflt-swap-')}@example.com"
    first = ctx.unique_name("sim2real-dflt-first-")
    second = ctx.unique_name("sim2real-dflt-second-")

    for name in (first, second):
        sesv2.create_configuration_set(ConfigurationSetName=name, Tags=label)
        ctx.on_cleanup(
            _drop(
                lambda n=name: sesv2.delete_configuration_set(ConfigurationSetName=n),
                "NotFoundException",
            )
        )
    sesv2.create_email_identity(EmailIdentity=identity, Tags=label)
    ctx.on_cleanup(
        _drop(lambda: sesv2.delete_email_identity(EmailIdentity=identity), "NotFoundException")
    )

    _default_set_becomes(sesv2, identity, None)
    sesv2.put_email_identity_configuration_set_attributes(
        EmailIdentity=identity, ConfigurationSetName=first
    )
    _default_set_becomes(sesv2, identity, first)

    sesv2.put_email_identity_configuration_set_attributes(
        EmailIdentity=identity, ConfigurationSetName=second
    )
    now = _default_set_becomes(sesv2, identity, second)
    assert now == second, f"after the second assignment the identity names {now!r}, not {second!r}"

    sesv2.delete_configuration_set(ConfigurationSetName=first)
    gone = _refused(lambda: sesv2.get_configuration_set(ConfigurationSetName=first))
    assert gone == ("NotFoundException", f"Configuration set <{first}> does not exist."), (
        f"reading the deleted displaced set gave {gone!r}"
    )
    kept = sesv2.get_email_identity(EmailIdentity=identity).get("ConfigurationSetName")
    assert kept == second, (
        f"deleting the displaced set changed the identity's default to {kept!r}; expected {second!r}"
    )
    still = sesv2.get_configuration_set(ConfigurationSetName=second)["ConfigurationSetName"]
    assert still == second, f"the current default set should still exist, GetConfigurationSet gave {still!r}"

    back = _refused(
        lambda: sesv2.put_email_identity_configuration_set_attributes(
            EmailIdentity=identity, ConfigurationSetName=first
        )
    )
    assert back == ("NotFoundException", f"Configuration set <{first}> does not exist."), (
        f"re-assigning the deleted set gave {back!r}"
    )
    after = sesv2.get_email_identity(EmailIdentity=identity).get("ConfigurationSetName")
    assert after == second, f"the refused re-assignment left the default at {after!r}, not {second!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
