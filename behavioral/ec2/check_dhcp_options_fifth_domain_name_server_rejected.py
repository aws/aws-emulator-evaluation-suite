"""dhcp-options-fifth-domain-name-server-rejected."""
from __future__ import annotations

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "dhcp-options-fifth-domain-name-server-rejected"
GROUP = "dhcp-options"
SERVICES = ["ec2"]

_FOUR = ["192.0.2.40", "192.0.2.41", "198.51.100.42", "203.0.113.43"]
_FIFTH = "203.0.113.44"


def _refusal(fn):
    """(code, message) of the refusal ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _delete_options(ec2, options_id):
    try:
        ec2.delete_dhcp_options(DhcpOptionsId=options_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "InvalidDhcpOptionID.NotFound":
            raise


def _tag_spec(name):
    return [{"ResourceType": "dhcp-options",
             "Tags": [{"Key": "Name", "Value": name}, {"Key": "sim2real", "Value": name}]}]


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateDhcpOptions accepts four domain-name-servers and refuses a fifth, creating no set,
    since the option holds at most four DNS server addresses.
    """
    ec2 = ctx.client("ec2")
    ok_name = ctx.unique_name("sim2real-behav-dhcp4-")
    accepted = ec2.create_dhcp_options(
        DhcpConfigurations=[{"Key": "domain-name-servers", "Values": _FOUR}],
        TagSpecifications=_tag_spec(ok_name),
    )["DhcpOptions"]
    ok_id = accepted["DhcpOptionsId"]
    ctx.on_cleanup(lambda oid=ok_id: _delete_options(ec2, oid))
    stored = sorted(v["Value"] for c in accepted["DhcpConfigurations"] for v in c["Values"])
    assert stored == sorted(_FOUR), f"four servers were stored as {stored!r}"

    bad_name = ctx.unique_name("sim2real-behav-dhcp5-")
    holder = {}

    def _create_five():
        resp = ec2.create_dhcp_options(
            DhcpConfigurations=[{"Key": "domain-name-servers", "Values": _FOUR + [_FIFTH]}],
            TagSpecifications=_tag_spec(bad_name),
        )
        holder["id"] = resp["DhcpOptions"]["DhcpOptionsId"]
        ctx.on_cleanup(lambda oid=holder["id"]: _delete_options(ec2, oid))
        return resp

    got = _refusal(_create_five)
    listed = ",".join(_FOUR + [_FIFTH])
    want = (
        "InvalidParameterValue",
        f"Value ({listed}) for parameter value is invalid. Invalid DHCP option value.",
    )
    assert got == want, f"five servers were refused with {got!r}, expected {want!r}"

    leaked = ec2.describe_dhcp_options(
        Filters=[{"Name": "tag:Name", "Values": [bad_name]}]
    )["DhcpOptions"]
    assert leaked == [], f"the refused request still created {len(leaked)} DHCP option set(s)"

    reread = ec2.describe_dhcp_options(DhcpOptionsIds=[ok_id])["DhcpOptions"]
    assert len(reread) == 1, f"the four-server set read back {len(reread)} times"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
