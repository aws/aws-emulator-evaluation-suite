"""associate-resolver-rule-all-digit-name-rejected."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'associate-resolver-rule-all-digit-name-rejected'
GROUP = 'resolver-rules'
SERVICES = ['route53resolver']

_DIGITS_ONLY = "8053"
_MIXED = "8053 forward_zone-a"
_ASSOC_WAIT_S = 240


def _assert_id(value, prefix: str, what: str) -> None:
    """A Resolver id is its type prefix then lowercase hex, at most 64 characters in all."""
    assert isinstance(value, str) and len(value) <= 64 and re.fullmatch(
        re.escape(prefix) + r"[0-9a-f]+", value), f"{what} has the form {value!r}"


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


def _refused(fn) -> tuple[str, str]:
    """(code, message) of the refusal ``fn`` meets; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the request was accepted, expected a refusal: {answer!r}")


def _cap(ctx, ceiling: float, margin: float = 60.0) -> float:
    left = ctx.time_left()
    return ceiling if left is None else max(5.0, min(ceiling, left - margin))


def _until(read, done, budget_s: float, what: str):
    """Read until ``done(value)``, at most 2 s apart; raises quoting the last read on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(2)


def _associations(rsv, rule_id: str) -> list[dict]:
    found: list[dict] = []
    kwargs = {"Filters": [{"Name": "ResolverRuleId", "Values": [rule_id]}]}
    while True:
        page = rsv.list_resolver_rule_associations(**kwargs)
        found.extend(page.get("ResolverRuleAssociations", []))
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]


def _association_state(rsv, assoc_id: str) -> str:
    try:
        got = rsv.get_resolver_rule_association(ResolverRuleAssociationId=assoc_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return "gone"
        raise
    return got["ResolverRuleAssociation"]["Status"]


def _disassociate(ctx, rsv, rule_id: str, vpc_id: str, assoc_id: str) -> None:
    """Disassociate once the association settles, then wait until it no longer reads back."""
    _until(lambda: _association_state(rsv, assoc_id), lambda s: s != "CREATING",
           _cap(ctx, _ASSOC_WAIT_S, 5.0), "association out of CREATING")
    try:
        rsv.disassociate_resolver_rule(VPCId=vpc_id, ResolverRuleId=rule_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _until(lambda: _association_state(rsv, assoc_id), lambda s: s == "gone",
           _cap(ctx, _ASSOC_WAIT_S, 5.0), "association removed")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """AssociateResolverRule refuses an association Name made only of digits and creates nothing,
    while a Name mixing those digits with letters, spaces, hyphens and underscores associates.
    """
    rsv = ctx.client("route53resolver")
    ec2 = ctx.client("ec2")

    vpc_id = ec2.create_vpc(
        CidrBlock="10.83.0.0/24",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "sim2real", "Value": CHECK},
            {"Key": "Name", "Value": ctx.unique_name("sim2real-r53r-digits-")},
        ]}],
    )["Vpc"]["VpcId"]
    assert isinstance(vpc_id, str) and re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), (
        f"the VPC id has the form {vpc_id!r}")
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))

    rule = rsv.create_resolver_rule(
        CreatorRequestId=str(uuid.uuid4()),
        Name=ctx.unique_name("sim2real-r53r-digits-rule-"),
        RuleType="SYSTEM",
        DomainName=f"{uuid.uuid4().hex[:12]}.corp.example.com",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["ResolverRule"]
    rule_id = rule["Id"]
    _assert_id(rule_id, "rslvr-rr-", "the resolver rule id")
    ctx.on_cleanup(_teardown(lambda r=rule_id: rsv.delete_resolver_rule(ResolverRuleId=r),
                             "ResourceNotFoundException"))
    _until(lambda: rsv.get_resolver_rule(ResolverRuleId=rule_id)["ResolverRule"]["Status"],
           lambda s: s == "COMPLETE", _cap(ctx, 120), "resolver rule COMPLETE")

    got = _refused(lambda: rsv.associate_resolver_rule(
        ResolverRuleId=rule_id, VPCId=vpc_id, Name=_DIGITS_ONLY))
    assert got == (
        "ValidationException",
        f"1 validation error detected: Value '{_DIGITS_ONLY}' at 'name' failed to satisfy"
        " constraint: Member must satisfy regular expression pattern:"
        " (?!^[0-9]+$)([a-zA-Z0-9\\-_' ']+)",
    ), f"an all-digit association Name was refused with {got!r}"

    leaked = _associations(rsv, rule_id)
    assert leaked == [], f"the refused association still lists: {leaked!r}"

    assoc = rsv.associate_resolver_rule(
        ResolverRuleId=rule_id, VPCId=vpc_id, Name=_MIXED)["ResolverRuleAssociation"]
    assoc_id = assoc["Id"]
    ctx.on_cleanup(lambda a=assoc_id, r=rule_id, v=vpc_id: _disassociate(ctx, rsv, r, v, a))
    _assert_id(assoc_id, "rslvr-rrassoc-", "the association id")

    _until(lambda: _association_state(rsv, assoc_id), lambda s: s == "COMPLETE",
           _cap(ctx, _ASSOC_WAIT_S), "association COMPLETE")
    read = rsv.get_resolver_rule_association(
        ResolverRuleAssociationId=assoc_id)["ResolverRuleAssociation"]
    seen = (read.get("Name"), read.get("VPCId"), read.get("ResolverRuleId"))
    assert seen == (_MIXED, vpc_id, rule_id), f"the association reads back as {seen!r}"

    listed = [(a["Id"], a.get("Name")) for a in _associations(rsv, rule_id)]
    assert listed == [(assoc_id, _MIXED)], f"the rule's associations list as {listed!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
