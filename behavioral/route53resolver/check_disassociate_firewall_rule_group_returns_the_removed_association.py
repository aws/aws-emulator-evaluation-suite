"""disassociate-firewall-rule-group-returns-the-removed-association."""
from __future__ import annotations

import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "disassociate-firewall-rule-group-returns-the-removed-association"
GROUP = "dns-firewall-association"
SERVICES = ["route53resolver"]

_PRIORITY = 2101
_IDENTITY_FIELDS = (
    "Id",
    "Arn",
    "FirewallRuleGroupId",
    "VpcId",
    "Name",
    "Priority",
    "MutationProtection",
    "CreatorRequestId",
    "CreationTime",
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, it answered {answer!r}")


def _trace_free(message: str) -> str:
    """The message with its per-request trailing ``Trace Id: "<id>"`` cut off and quoted shape kept."""
    stem, marker, trace = message.rpartition(' Trace Id: "')
    if marker and trace.endswith('"') and len(trace) > 1:
        return stem + marker + '<trace>"'
    return message


def _wait_for(read, done, *, what: str, budget_s: float):
    """Poll ``read()`` until ``done(value)``; raise naming the last value at the deadline."""
    deadline = time.monotonic() + budget_s
    pause = 1.0
    while True:
        value = read()
        if done(value):
            return value
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} not reached in {budget_s:.0f}s; last read {value!r}")
        time.sleep(pause)
        pause = min(pause * 1.5, 2.0)


def _vpc_associations(r53r, vpc_id: str) -> list:
    found = []
    token = None
    while True:
        kwargs = {"VpcId": vpc_id}
        if token:
            kwargs["NextToken"] = token
        page = r53r.list_firewall_rule_group_associations(**kwargs)
        found.extend(page["FirewallRuleGroupAssociations"])
        token = page.get("NextToken")
        if not token:
            return found


def _drop_association(r53r, assoc_id: str, budget_s: float) -> None:
    """Disassociate when still present, then wait until a read answers not-found."""
    try:
        r53r.disassociate_firewall_rule_group(FirewallRuleGroupAssociationId=assoc_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise

    def gone():
        try:
            r53r.get_firewall_rule_group_association(FirewallRuleGroupAssociationId=assoc_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return True
            raise
        return False

    _wait_for(gone, bool, what="association removal", budget_s=budget_s)


@tags(
    "axis:happy-path",
    "cap:c4",
    "concern:negative-classes",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """DisassociateFirewallRuleGroup answers with the association it removes, identical to the
    one GetFirewallRuleGroupAssociation read, and the association then stops resolving anywhere.

    Reference: https://docs.aws.amazon.com/Route53/latest/APIReference/API_route53resolver_DisassociateFirewallRuleGroup.html
    """
    r53r = ctx.client("route53resolver")
    ec2 = ctx.client("ec2")
    left = ctx.time_left()
    left = 600.0 if left is None else left
    wait_s = max(30.0, min(240.0, left / 3))

    vpc_name = ctx.unique_name("sim2real-r53r-fwdis-vpc")
    vpc_id = ec2.create_vpc(
        CidrBlock="10.71.0.0/24",
        TagSpecifications=[
            {
                "ResourceType": "vpc",
                "Tags": [{"Key": "Name", "Value": vpc_name}, {"Key": "sim2real", "Value": CHECK}],
            }
        ],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: ec2.delete_vpc(VpcId=v), "InvalidVpcID.NotFound"))
    assert re.fullmatch(r"vpc-[0-9a-f]{8,17}", vpc_id), f"VpcId has an unexpected form: {vpc_id!r}"

    group = r53r.create_firewall_rule_group(
        CreatorRequestId=str(uuid.uuid4()),
        Name=ctx.unique_name("sim2real-r53r-fwdis-rg"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["FirewallRuleGroup"]
    group_id = group["Id"]
    ctx.on_cleanup(
        _teardown(
            lambda g=group_id: r53r.delete_firewall_rule_group(FirewallRuleGroupId=g),
            "ResourceNotFoundException",
        )
    )
    assert re.fullmatch(r"rslvr-frg-[0-9a-f]+", group_id), f"rule group id form: {group_id!r}"

    assoc_name = ctx.unique_name("sim2real-r53r-fwdis-as")
    request_id = str(uuid.uuid4())
    created = r53r.associate_firewall_rule_group(
        CreatorRequestId=request_id,
        FirewallRuleGroupId=group_id,
        VpcId=vpc_id,
        Priority=_PRIORITY,
        Name=assoc_name,
        MutationProtection="DISABLED",
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["FirewallRuleGroupAssociation"]
    assoc_id = created["Id"]
    ctx.on_cleanup(lambda a=assoc_id: _drop_association(r53r, a, wait_s))
    assert re.fullmatch(r"rslvr-frgassoc-[0-9a-f]+", assoc_id), f"association id form: {assoc_id!r}"
    assoc_arn = created["Arn"]
    assert re.fullmatch(
        rf"arn:[^:]+:route53resolver:{re.escape(ctx.region)}:{ctx.account}:"
        rf"firewall-rule-group-association/{re.escape(assoc_id)}",
        assoc_arn,
    ), f"association ARN has an unexpected form: {assoc_arn!r}"

    before = _wait_for(
        lambda: r53r.get_firewall_rule_group_association(
            FirewallRuleGroupAssociationId=assoc_id
        )["FirewallRuleGroupAssociation"],
        lambda a: a["Status"] == "COMPLETE",
        what="association status COMPLETE",
        budget_s=wait_s,
    )
    expected = {
        "Id": assoc_id,
        "Arn": assoc_arn,
        "FirewallRuleGroupId": group_id,
        "VpcId": vpc_id,
        "Name": assoc_name,
        "Priority": _PRIORITY,
        "MutationProtection": "DISABLED",
        "CreatorRequestId": request_id,
    }
    seen = {k: before.get(k) for k in expected}
    assert seen == expected, f"the COMPLETE association reads {seen!r}, expected {expected!r}"

    removed = r53r.disassociate_firewall_rule_group(FirewallRuleGroupAssociationId=assoc_id)[
        "FirewallRuleGroupAssociation"
    ]
    returned = {k: removed.get(k) for k in _IDENTITY_FIELDS}
    read = {k: before.get(k) for k in _IDENTITY_FIELDS}
    assert returned == read, (
        f"the disassociate answer {returned!r} is not the association that was read {read!r}"
    )
    assert removed.get("Status") in ("DELETING", "COMPLETE"), (
        f"the removed association reports Status {removed.get('Status')!r}"
    )

    _wait_for(
        lambda: [a["Id"] for a in _vpc_associations(r53r, vpc_id)],
        lambda ids: assoc_id not in ids,
        what="association absent from the VPC's association list",
        budget_s=wait_s,
    )

    gone = f'[RSLVR-02025] Can’t find the resource with ID "{assoc_id}". Trace Id: "<trace>"'
    code, message = _refusal(
        lambda: r53r.get_firewall_rule_group_association(FirewallRuleGroupAssociationId=assoc_id)
    )
    assert (code, _trace_free(message)) == ("ResourceNotFoundException", gone), (
        f"reading the removed association answered {(code, message)!r}"
    )

    code, message = _refusal(
        lambda: r53r.disassociate_firewall_rule_group(FirewallRuleGroupAssociationId=assoc_id)
    )
    assert (code, _trace_free(message)) == ("ResourceNotFoundException", gone), (
        f"disassociating the removed association again answered {(code, message)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
