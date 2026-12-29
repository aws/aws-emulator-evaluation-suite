"""create-security-configuration-unknown-kerberos-provider-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-security-configuration-unknown-kerberos-provider-rejected"
GROUP = "kerberos"
SERVICES = ["emr"]


def _document(provider: str) -> str:
    return json.dumps({"AuthenticationConfiguration": {"KerberosConfiguration": {
        "Provider": provider,
        "ClusterDedicatedKdcConfiguration": {"TicketLifetimeInHours": 12}}}})


def _remove(emr, name: str):
    """Delete security configuration ``name``, tolerating only its does-not-exist answer."""
    def go() -> None:
        try:
            emr.delete_security_configuration(Name=name)
        except ClientError as exc:
            err = exc.response["Error"]
            if err["Code"] == "InvalidRequestException" and "does not exist" in err.get("Message", ""):
                return
            raise
    return go


def _refused_with(call) -> tuple[str, str]:
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, AWS answered {answer!r}")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A Kerberos provider outside ClusterDedicatedKdc and ExternalKdc is refused naming the allowed
    values, while the same document with ClusterDedicatedKdc is stored and reads back.

    Reference: https://docs.aws.amazon.com/emr/latest/ManagementGuide/emr-create-security-configuration.html
    """
    emr = ctx.client("emr")
    good = ctx.unique_name("sim2real-kprov-ok-")
    emr.create_security_configuration(Name=good, SecurityConfiguration=_document("ClusterDedicatedKdc"))
    ctx.on_cleanup(_remove(emr, good))
    kept = json.loads(emr.describe_security_configuration(Name=good)["SecurityConfiguration"])
    assert kept["AuthenticationConfiguration"]["KerberosConfiguration"]["Provider"] == (
        "ClusterDedicatedKdc"), f"the accepted document reads back as {kept!r}"

    bad = ctx.unique_name("sim2real-kprov-bad-")
    ctx.on_cleanup(_remove(emr, bad))
    got = _refused_with(lambda: emr.create_security_configuration(
        Name=bad, SecurityConfiguration=_document("ActiveDirectoryKdc")))
    assert got == ("InvalidRequestException",
                   "Invalid security configuration; instance value (ActiveDirectoryKdc) is not "
                   "allowed; allowed values: [ClusterDedicatedKdc, ExternalKdc]."), (
        f"an unknown Kerberos provider gave {got!r}")

    missing = _refused_with(lambda: emr.describe_security_configuration(Name=bad))
    assert missing == ("InvalidRequestException",
                       f'Security configuration with name "{bad}" does not exist.'), (
        f"reading the refused configuration gave {missing!r}")

    # The name the refusal never stored is free: the accepted document now takes it.
    emr.create_security_configuration(Name=bad, SecurityConfiguration=_document("ClusterDedicatedKdc"))
    reused = json.loads(emr.describe_security_configuration(Name=bad)["SecurityConfiguration"])
    assert reused == kept, f"the reused name holds {reused!r}, expected {kept!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
