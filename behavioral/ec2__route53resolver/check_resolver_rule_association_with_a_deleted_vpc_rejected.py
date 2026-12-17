"""resolver-rule-association-with-a-deleted-vpc-rejected."""
from __future__ import annotations

import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "resolver-rule-association-with-a-deleted-vpc-rejected"
GROUP = "resolver-rules"
SERVICES = ["ec2", "route53resolver"]

_ASSOCIATION_BUDGET_S = 300.0  # a rule association settles from CREATING within minutes


def _guarded(undo, *gone_codes: str):
    """A cleanup that runs ``undo`` and treats only the resource's not-found codes as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a success raises naming its answer."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded with {answer!r}")


def _vpc(ctx, ec2, cidr: str) -> str:
    vpc_id = ec2.create_vpc(
        CidrBlock=cidr,
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "Name", "Value": ctx.unique_name("sim2real-xsvc-vpc-")},
            {"Key": "sim2real", "Value": CHECK}]}],
    )["Vpc"]["VpcId"]
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"CreateVpc returned VpcId {vpc_id!r}"
    ctx.on_cleanup(_guarded(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    return vpc_id


def _associations_of(rr, rule_id: str) -> list[dict]:
    pages = rr.get_paginator("list_resolver_rule_associations").paginate(
        Filters=[{"Name": "ResolverRuleId", "Values": [rule_id]}]
    )
    return [a for page in pages for a in page["ResolverRuleAssociations"]]


def _drop_association(rr, rule_id: str, vpc_id: str, association_id: str) -> None:
    """Disassociate, then wait until the association no longer reads back."""
    try:
        rr.disassociate_resolver_rule(ResolverRuleId=rule_id, VPCId=vpc_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    deadline = time.monotonic() + _ASSOCIATION_BUDGET_S
    while True:
        try:
            rr.get_resolver_rule_association(ResolverRuleAssociationId=association_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"the association still reads back {_ASSOCIATION_BUDGET_S}s on")
        time.sleep(2)


def _settled(rr, association_id: str) -> dict:
    deadline = time.monotonic() + _ASSOCIATION_BUDGET_S
    while True:
        found = rr.get_resolver_rule_association(
            ResolverRuleAssociationId=association_id
        )["ResolverRuleAssociation"]
        if found["Status"] != "CREATING":
            return found
        if time.monotonic() > deadline:
            raise AssertionError(f"the association is still CREATING after {_ASSOCIATION_BUDGET_S}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """AssociateResolverRule naming a VPC that EC2 has deleted is refused with
    InvalidParameterException and adds no association, while a live VPC associates COMPLETE.
    """
    ec2 = ctx.client("ec2")
    rr = ctx.client("route53resolver")

    live_vpc = _vpc(ctx, ec2, "10.89.0.0/16")
    gone_vpc = _vpc(ctx, ec2, "10.90.0.0/16")
    assert gone_vpc != live_vpc, "two CreateVpc calls returned the same VpcId"
    ec2.delete_vpc(VpcId=gone_vpc)
    deadline = time.monotonic() + 60.0
    while True:
        try:
            ec2.describe_vpcs(VpcIds=[gone_vpc])
        except ClientError as exc:
            assert exc.response["Error"]["Code"] == "InvalidVpcID.NotFound", (
                f"describing the deleted VPC gave {exc.response['Error']!r}"
            )
            break
        assert time.monotonic() < deadline, "EC2 still describes the VPC it deleted after 60s"
        time.sleep(2)

    rule_id = rr.create_resolver_rule(
        CreatorRequestId=ctx.unique_name("sim2real-xsvc-req-"),
        Name=ctx.unique_name("sim2real-xsvc-rule-"),
        RuleType="SYSTEM",
        DomainName=ctx.unique_name("sim2real-xsvc-dom-").lower() + ".test",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ResolverRule"]["Id"]
    assert re.fullmatch(r"rslvr-rr-[0-9a-f]{17}", rule_id), f"CreateResolverRule returned Id {rule_id!r}"
    ctx.on_cleanup(_guarded(lambda: rr.delete_resolver_rule(ResolverRuleId=rule_id),
                            "ResourceNotFoundException"))

    control = rr.associate_resolver_rule(ResolverRuleId=rule_id, VPCId=live_vpc)
    control_id = control["ResolverRuleAssociation"]["Id"]
    assert re.fullmatch(r"rslvr-rrassoc-[0-9a-f]{17}", control_id), (
        f"AssociateResolverRule returned Id {control_id!r}"
    )
    ctx.on_cleanup(lambda: _drop_association(rr, rule_id, live_vpc, control_id))
    settled = _settled(rr, control_id)
    assert settled["Status"] == "COMPLETE", f"the live VPC's association settled as {settled!r}"
    assert settled["VPCId"] == live_vpc, f"the association names {settled['VPCId']!r}"

    def associate_gone():
        made = rr.associate_resolver_rule(ResolverRuleId=rule_id, VPCId=gone_vpc)
        made_id = made["ResolverRuleAssociation"]["Id"]
        ctx.on_cleanup(lambda: _drop_association(rr, rule_id, gone_vpc, made_id))
        return made

    code, message = _refusal(associate_gone)
    assert code == "InvalidParameterException", f"the deleted VPC gave {code!r}: {message!r}"
    assert message == f"The vpc ID '{gone_vpc}' does not exist", (
        f"unexpected refusal message {message!r}"
    )
    want = [(live_vpc, "COMPLETE")]
    deadline = time.monotonic() + 60.0
    while True:
        pairs = sorted((a["VPCId"], a["Status"]) for a in _associations_of(rr, rule_id))
        if pairs == want or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert pairs == want, f"the rule's associations are {pairs!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
