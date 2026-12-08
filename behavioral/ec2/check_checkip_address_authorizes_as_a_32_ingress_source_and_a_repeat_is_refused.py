"""checkip-address-authorizes-as-a-32-ingress-source-and-a-repeat-is-refused."""
from __future__ import annotations

import ipaddress
import re

import requests
from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "checkip-address-authorizes-as-a-32-ingress-source-and-a-repeat-is-refused"
GROUP = "network"
SERVICES = ["ec2"]

_DOTTED_QUAD = re.compile(r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}\n")
_PORT = 5432


def _undo(fn, *gone: str):
    """Run a delete in cleanup; only the resource's own not-found codes mean it is already gone."""

    def run_undo() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise

    return run_undo


@tags("axis:rejection", "cap:c5", "concern:negative-classes", "concern:data-plane", "dp:endpoint", "plane:data")
def run(ctx) -> None:
    """The documented public-address host answers 200 with exactly one IPv4 dotted quad and a
    newline, which a security group accepts once as a /32 ingress source and lists back
    unchanged; authorizing the same rule again is refused as a duplicate.

    Reference: https://docs.aws.amazon.com/powershell/v5/userguide/pstools-ec2-sg.html
    """
    # side-channel: the address host is the subject; customers fetch it by its documented URL.
    resp = requests.get(
        ctx.service_url("https://checkip.amazonaws.com") + "/",
        verify=ctx.http_verify, timeout=30,
    )
    assert resp.status_code == 200, f"the address host answered {resp.status_code}"
    body = resp.content.decode("ascii")
    assert _DOTTED_QUAD.fullmatch(body), (
        f"the body is not one dotted quad and a newline: {len(body)} chars, "
        f"{body.count(chr(10))} newline(s), {body.count('.')} dot(s)"
    )
    address = ipaddress.ip_address(body[:-1])
    assert address.version == 4, f"the answer parsed as IPv{address.version}"
    assert str(address) == body[:-1], "the dotted quad is not in canonical form"
    cidr = str(ipaddress.ip_network(f"{address}/32"))

    ec2 = ctx.client("ec2")
    vpc_id = ec2.create_vpc(CidrBlock="10.71.0.0/16")["Vpc"]["VpcId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    group_id = ec2.create_security_group(
        GroupName=ctx.unique_name("ingress-"), Description="one /32 ingress source", VpcId=vpc_id,
    )["GroupId"]
    ctx.on_cleanup(_undo(lambda: ec2.delete_security_group(GroupId=group_id),
                         "InvalidGroup.NotFound"))
    permissions = [{"IpProtocol": "tcp", "FromPort": _PORT, "ToPort": _PORT,
                    "IpRanges": [{"CidrIp": cidr}]}]
    ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=permissions)
    try:
        ec2.authorize_security_group_ingress(GroupId=group_id, IpPermissions=permissions)
    except ClientError as exc:
        err = exc.response["Error"]
    else:
        raise AssertionError("authorizing the same /32 rule a second time succeeded")
    assert err["Code"] == "InvalidPermission.Duplicate", f"the repeat was refused with {err['Code']!r}"
    # The message names the run's own /32 once; its structure around that peer is graded.
    message = err["Message"]
    assert message.count(cidr) == 1, "the duplicate refusal's message does not name the /32 once"
    shape = message.replace(cidr, "<peer>")
    assert shape == (
        f'the specified rule "peer: <peer>, TCP, from port: {_PORT}, to port: {_PORT}, ALLOW" '
        "already exists"
    ), f"the duplicate refusal's message is {shape!r}"

    rules = ec2.describe_security_group_rules(
        Filters=[{"Name": "group-id", "Values": [group_id]}]
    )["SecurityGroupRules"]
    ingress = [(r["IpProtocol"], r["FromPort"], r["ToPort"], r.get("CidrIpv4"))
               for r in rules if not r["IsEgress"]]
    assert ingress == [("tcp", _PORT, _PORT, cidr)], (
        "the group's ingress rules are "
        f"{[(p, f, t, 'the /32' if c == cidr else c and 'another source') for p, f, t, c in ingress]!r}"
        f", expected one tcp {_PORT} rule from the /32"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
