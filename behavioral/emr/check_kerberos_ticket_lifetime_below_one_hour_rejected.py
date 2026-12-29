"""kerberos-ticket-lifetime-below-one-hour-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kerberos-ticket-lifetime-below-one-hour-rejected"
GROUP = "security-configuration-kerberos"
SERVICES = ["emr"]

_LOWEST_HOURS = 1


def _dedicated_kdc(hours: int) -> str:
    """A security configuration whose cluster-dedicated KDC issues tickets for ``hours``."""
    return json.dumps({"AuthenticationConfiguration": {"KerberosConfiguration": {
        "Provider": "ClusterDedicatedKdc",
        "ClusterDedicatedKdcConfiguration": {"TicketLifetimeInHours": hours},
    }}})


def _code_and_message(call) -> tuple[str, str]:
    """(code, message) of the error ``call`` raises; an answer instead fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was expected to be refused, AWS answered {answer!r}")


def _absent_message(name: str) -> str:
    return f'Security configuration with name "{name}" does not exist.'


def _remove(emr, name: str) -> None:
    """Delete the security configuration; only its own not-found answer counts as already gone."""
    try:
        emr.delete_security_configuration(Name=name)
    except ClientError as exc:
        err = exc.response["Error"]
        if (err["Code"], err.get("Message")) != ("InvalidRequestException", _absent_message(name)):
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A cluster-dedicated KDC ticket lifetime of 0 hours is refused below its minimum of 1 and
    stores nothing; the same configuration at 1 hour is accepted and reads back at 1.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-create-security-configuration.html
    """
    emr = ctx.client("emr")
    name = ctx.unique_name("sim2real-emr-ticket-")
    # Registered before the refused create, so a create AWS wrongly accepts is still deleted.
    ctx.on_cleanup(lambda: _remove(emr, name))

    refused = _code_and_message(lambda: emr.create_security_configuration(
        Name=name, SecurityConfiguration=_dedicated_kdc(_LOWEST_HOURS - 1)))
    assert refused == (
        "InvalidRequestException",
        f"Invalid security configuration; instance value ({_LOWEST_HOURS - 1}) is not allowed; "
        f"minimum allowed value is: {_LOWEST_HOURS}."), (
        f"a {_LOWEST_HOURS - 1}-hour ticket lifetime must be refused, got {refused!r}")

    nothing = _code_and_message(lambda: emr.describe_security_configuration(Name=name))
    assert nothing == ("InvalidRequestException", _absent_message(name)), (
        f"the refused create must leave {name!r} unused, got {nothing!r}")

    created = emr.create_security_configuration(
        Name=name, SecurityConfiguration=_dedicated_kdc(_LOWEST_HOURS))
    assert created["Name"] == name, f"the create at the minimum answered {created['Name']!r}"

    stored = json.loads(emr.describe_security_configuration(Name=name)["SecurityConfiguration"])
    hours = (stored["AuthenticationConfiguration"]["KerberosConfiguration"]
             ["ClusterDedicatedKdcConfiguration"]["TicketLifetimeInHours"])
    assert hours == _LOWEST_HOURS, f"the stored ticket lifetime must be {_LOWEST_HOURS}, got {stored!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
