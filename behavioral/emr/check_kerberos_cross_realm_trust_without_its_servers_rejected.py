"""kerberos-cross-realm-trust-without-its-servers-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "kerberos-cross-realm-trust-without-its-servers-rejected"
GROUP = "security-configuration-kerberos"
SERVICES = ["emr"]

# The other realm of the trust, on a reserved documentation domain.
_TRUSTED = {
    "Realm": "AD.EXAMPLE.COM",
    "Domain": "ad.example.com",
    "AdminServer": "ad.example.com:749",
    "KdcServer": "ad.example.com:88",
}


def _with_trust(trust: dict) -> str:
    """A cluster-dedicated KDC security configuration trusting the realm ``trust`` describes."""
    return json.dumps({"AuthenticationConfiguration": {"KerberosConfiguration": {
        "Provider": "ClusterDedicatedKdc",
        "ClusterDedicatedKdcConfiguration": {
            "TicketLifetimeInHours": 12,
            "CrossRealmTrustConfiguration": trust,
        },
    }}})


def _why_refused(call) -> tuple[str, str]:
    """(code, message) ``call`` fails with; a call that succeeds fails the check instead."""
    try:
        result = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, the call returned {result!r}")


def _not_found(name: str) -> tuple[str, str]:
    return "InvalidRequestException", f'Security configuration with name "{name}" does not exist.'


def _delete_config(emr, name: str) -> None:
    """Delete one security configuration; anything but its not-found answer raises."""
    try:
        emr.delete_security_configuration(Name=name)
    except ClientError as exc:
        if (exc.response["Error"]["Code"], exc.response["Error"].get("Message")) != _not_found(name):
            raise


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A cross-realm trust that names only its Realm is refused, listing AdminServer, Domain and
    KdcServer as missing; the trust with all four members is accepted and stored as sent.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-create-security-configuration.html
    """
    emr = ctx.client("emr")
    name = ctx.unique_name("sim2real-emr-trust-")
    # Registered before the refused create: a create AWS wrongly accepts is still deleted.
    ctx.on_cleanup(lambda: _delete_config(emr, name))

    realm_only = {"Realm": _TRUSTED["Realm"]}
    refused = _why_refused(lambda: emr.create_security_configuration(
        Name=name, SecurityConfiguration=_with_trust(realm_only)))
    missing = ", ".join(sorted(set(_TRUSTED) - set(realm_only)))
    assert refused == (
        "InvalidRequestException",
        f"Invalid security configuration; object has missing required properties: [{missing}]."), (
        f"a trust naming only its realm must be refused, got {refused!r}")

    unused = _why_refused(lambda: emr.describe_security_configuration(Name=name))
    assert unused == _not_found(name), f"the refused create must store nothing, got {unused!r}"

    emr.create_security_configuration(Name=name, SecurityConfiguration=_with_trust(_TRUSTED))
    stored = json.loads(emr.describe_security_configuration(Name=name)["SecurityConfiguration"])
    trust = (stored["AuthenticationConfiguration"]["KerberosConfiguration"]
             ["ClusterDedicatedKdcConfiguration"]["CrossRealmTrustConfiguration"])
    assert trust == _TRUSTED, f"the stored trust must be {_TRUSTED!r}, got {trust!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
