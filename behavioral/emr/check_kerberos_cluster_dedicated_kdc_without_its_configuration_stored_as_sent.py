"""kerberos-cluster-dedicated-kdc-without-its-configuration-stored-as-sent."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kerberos-cluster-dedicated-kdc-without-its-configuration-stored-as-sent"
GROUP = "security-configuration-kerberos"
SERVICES = ["emr"]

_BARE_KDC = {"AuthenticationConfiguration": {"KerberosConfiguration": {
    "Provider": "ClusterDedicatedKdc"}}}


def _missing(name: str) -> tuple[str, str]:
    return "InvalidRequestException", f'Security configuration with name "{name}" does not exist.'


def _refusal_of(call) -> tuple[str, str]:
    """(code, message) ``call`` is refused with; an answer fails the check."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to fail, AWS answered {answer!r}")


def _delete_named(emr, name: str) -> None:
    """Delete the security configuration ``name``; only its own not-found answer is tolerated."""
    try:
        emr.delete_security_configuration(Name=name)
    except ClientError as exc:
        if (exc.response["Error"]["Code"], exc.response["Error"].get("Message")) != _missing(name):
            raise


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A ClusterDedicatedKdc Kerberos block with no ClusterDedicatedKdcConfiguration is accepted at
    create and read back exactly as sent, with no ticket lifetime filled in; delete removes it.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-create-security-configuration.html
    """
    emr = ctx.client("emr")
    name = ctx.unique_name("sim2real-emr-barekdc-")

    created = emr.create_security_configuration(Name=name, SecurityConfiguration=json.dumps(_BARE_KDC))
    ctx.on_cleanup(lambda: _delete_named(emr, name))
    assert created["Name"] == name, f"the create must answer with {name!r}, got {created['Name']!r}"

    described = emr.describe_security_configuration(Name=name)
    assert described["Name"] == name, f"describe answered for {described['Name']!r}, not {name!r}"
    stored = json.loads(described["SecurityConfiguration"])
    assert stored == _BARE_KDC, f"the stored document must be {_BARE_KDC!r} as sent, got {stored!r}"

    emr.delete_security_configuration(Name=name)
    after = _refusal_of(lambda: emr.describe_security_configuration(Name=name))
    assert after == _missing(name), f"the deleted configuration must be gone, got {after!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
