"""security-group-rules-page-by-max-results-with-no-rule-repeated-or-lost."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "security-group-rules-page-by-max-results-with-no-rule-repeated-or-lost"
GROUP = "pagination"
SERVICES = ["ec2"]

_PAGE = 5
_PORTS = list(range(7101, 7112))


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _tagged(kind: str, name: str) -> list:
    return [{"ResourceType": kind, "Tags": [{"Key": "Name", "Value": name},
                                            {"Key": "sim2real", "Value": CHECK}]}]


def _walk(ec2, group_id: str) -> list:
    """Every page of the group's rules at ``_PAGE`` per page, as a list of rule lists."""
    pages, token, seen = [], None, set()
    while True:
        kwargs = {"Filters": [{"Name": "group-id", "Values": [group_id]}], "MaxResults": _PAGE}
        if token:
            kwargs["NextToken"] = token
        answer = ec2.describe_security_group_rules(**kwargs)
        pages.append(answer["SecurityGroupRules"])
        token = answer.get("NextToken")
        if token is None:
            return pages
        assert isinstance(token, str) and token, (
            f"page {len(pages)} issued a NextToken of {type(token).__name__} length "
            f"{len(token) if isinstance(token, str) else 'n/a'}")
        assert token not in seen, f"page {len(pages)} issued a NextToken an earlier page issued"
        seen.add(token)
        if len(pages) > 20:
            raise AssertionError(f"paging {len(pages)} pages for one group never ended")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Paging one group's rules at MaxResults 5 fills every page but the last with 5 rules, issues
    a fresh NextToken per page and lists every rule exactly once, matching the group itself.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/APIReference/API_DescribeSecurityGroupRules.html
    Reference: https://docs.aws.amazon.com/ec2/latest/devguide/ec2-api-pagination.html
    """
    ec2 = ctx.client("ec2")
    name = ctx.unique_name("sim2real-sgr-page-")

    vpc_id = ec2.create_vpc(CidrBlock="10.71.0.0/16",
                            TagSpecifications=_tagged("vpc", name))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"a VpcId of length {len(vpc_id)}"
    group_id = ec2.create_security_group(
        GroupName=name, Description="sim2real rules paging", VpcId=vpc_id,
        TagSpecifications=_tagged("security-group", name))["GroupId"]
    ctx.on_cleanup(_teardown(lambda g=group_id: ec2.delete_security_group(GroupId=g),
                             "InvalidGroup.NotFound"))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", group_id), f"a GroupId of length {len(group_id)}"

    granted = ec2.authorize_security_group_ingress(
        GroupId=group_id,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": p, "ToPort": p,
                        "IpRanges": [{"CidrIp": "10.71.0.0/16"}]} for p in _PORTS],
        TagSpecifications=_tagged("security-group-rule", name))["SecurityGroupRules"]
    ingress_ids = {r["SecurityGroupRuleId"] for r in granted}
    shapeless = [i for i in ingress_ids if not re.fullmatch(r"sgr-[0-9a-f]{8,17}", i)]
    assert not shapeless, f"{len(shapeless)} authorized rule ids are not sgr- ids"
    assert len(ingress_ids) == len(_PORTS), (
        f"authorizing {len(_PORTS)} ports returned {len(ingress_ids)} distinct rule ids")

    # A rule written moments ago may not be listed yet: walk again until every one is.
    deadline = time.monotonic() + 60.0
    while True:
        pages = _walk(ec2, group_id)
        listed = [r["SecurityGroupRuleId"] for page in pages for r in page]
        if ingress_ids <= set(listed) or time.monotonic() > deadline:
            break
        time.sleep(2.0)

    sizes = [len(page) for page in pages]
    assert sizes[:-1] == [_PAGE] * (len(sizes) - 1) and 0 < sizes[-1] <= _PAGE, (
        f"pages other than the last must hold exactly {_PAGE} rules and the last 1 to {_PAGE}: "
        f"{sizes!r}")
    assert len(listed) == len(set(listed)), f"a rule id was listed twice across pages {sizes!r}"
    missing = ingress_ids - set(listed)
    assert not missing, f"{len(missing)} authorized ingress rules never appeared in the pages"

    egress = [r for page in pages for r in page if r["IsEgress"]]
    assert len(egress) == 1, f"expected the group's one default egress rule, got {len(egress)}"
    assert (egress[0]["IpProtocol"], egress[0].get("CidrIpv4")) == ("-1", "0.0.0.0/0"), (
        f"the default egress rule read back as {egress[0]['IpProtocol']!r} "
        f"{egress[0].get('CidrIpv4')!r}")
    assert set(listed) == ingress_ids | {egress[0]["SecurityGroupRuleId"]}, (
        f"the pages held {len(set(listed))} rules, not the {len(ingress_ids)} ingress and 1 egress")

    paged_ports = sorted(r["FromPort"] for page in pages for r in page if not r["IsEgress"])
    deadline = time.monotonic() + 60.0
    while True:
        group = ec2.describe_security_groups(GroupIds=[group_id])["SecurityGroups"][0]
        group_ports = sorted(p["FromPort"] for p in group["IpPermissions"])
        if group_ports == _PORTS or time.monotonic() > deadline:
            break
        time.sleep(2.0)
    assert paged_ports == group_ports == _PORTS, (
        f"the paged ingress ports {paged_ports!r} and the group's own {group_ports!r} "
        f"differ from the authorized {_PORTS!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
