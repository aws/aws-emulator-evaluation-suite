"""reusable-delegation-set-from-a-private-zone-rejected."""
from __future__ import annotations

import re
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "reusable-delegation-set-from-a-private-zone-rejected"
GROUP = "delegation-sets"
SERVICES = ["route53"]


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn) -> tuple:
    """(code, message) of the ClientError ``fn()`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused, but it answered {answer!r}")


def _sets_by_reference(r53) -> dict:
    """CallerReference -> bare id for every reusable delegation set, following Marker."""
    found, args = {}, {}
    for _ in range(50):
        page = r53.list_reusable_delegation_sets(**args)
        for ds in page["DelegationSets"]:
            found[ds.get("CallerReference")] = ds["Id"].rsplit("/", 1)[-1]
        if not page["IsTruncated"]:
            return found
        args["Marker"] = page["NextMarker"]
    raise AssertionError("delegation set listing did not end in 50 pages")


def _zone(ctx, r53, stem: str, **private):
    apex = ctx.unique_name(stem).lower().replace("_", "-") + ".example.test."
    made = r53.create_hosted_zone(Name=apex, CallerReference=str(uuid.uuid4()), **private)
    zone_id = made["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda z=zone_id: r53.delete_hosted_zone(Id=z), "NoSuchHostedZone"))
    assert re.fullmatch(r"[A-Z0-9]{1,32}", zone_id), f"zone id shape: {made['HostedZone']['Id']!r}"
    return zone_id, made["HostedZone"]


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateReusableDelegationSet naming a private hosted zone is refused with InvalidArgument and
    creates no set, while the same request naming a public zone succeeds with its name servers.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_CreateReusableDelegationSet.html
    """
    ec2 = ctx.client("ec2")
    r53 = ctx.client("route53")

    vpc_id = ec2.create_vpc(
        CidrBlock="10.91.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [{"Key": "check", "Value": CHECK}]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))

    private_id, private_zone = _zone(
        ctx, r53, "rdspriv",
        VPC={"VPCRegion": ctx.region, "VPCId": vpc_id},
        HostedZoneConfig={"PrivateZone": True, "Comment": "private"},
    )
    assert private_zone["Config"]["PrivateZone"] is True, f"zone config {private_zone['Config']!r}"
    public_id, _ = _zone(ctx, r53, "rdspub")
    public_ns = sorted(r53.get_hosted_zone(Id=public_id)["DelegationSet"]["NameServers"])

    refused_ref = ctx.unique_name("rdspriv-ref-")
    code, message = _refused(lambda: r53.create_reusable_delegation_set(
        CallerReference=refused_ref, HostedZoneId=private_id))
    assert (code, message) == (
        "InvalidArgument", "At least one of the fields specified is not valid."
    ), f"private zone answered {code!r}: {message!r}"

    held = _sets_by_reference(r53)
    assert refused_ref not in held, "the refused request still created a delegation set"

    # Legal neighbour: the identical request on a public zone.
    ok_ref = ctx.unique_name("rdspub-ref-")
    made = r53.create_reusable_delegation_set(
        CallerReference=ok_ref, HostedZoneId=public_id)["DelegationSet"]
    made_id = made["Id"].rsplit("/", 1)[-1]

    def _retire(z=public_id, d=made_id) -> None:
        # the set is in use until its zone is deleted
        _teardown(lambda: r53.delete_hosted_zone(Id=z), "NoSuchHostedZone")()
        _teardown(lambda: r53.delete_reusable_delegation_set(Id=d), "NoSuchDelegationSet")()

    ctx.on_cleanup(_retire)
    assert re.fullmatch(r"[A-Z0-9]{1,32}", made_id), f"delegation set id shape: {made['Id']!r}"
    assert sorted(made["NameServers"]) == public_ns, (
        f"the set lists {sorted(made['NameServers'])!r}, the public zone uses {public_ns!r}"
    )
    assert _sets_by_reference(r53).get(ok_ref) == made_id, "the accepted set is not listed"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
