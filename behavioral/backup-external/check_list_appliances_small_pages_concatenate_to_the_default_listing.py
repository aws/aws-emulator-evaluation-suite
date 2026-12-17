"""list-appliances-small-pages-concatenate-to-the-default-listing."""
from __future__ import annotations

import ipaddress
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-appliances-small-pages-concatenate-to-the-default-listing"
GROUP = "pagination"
SERVICES = ["backup-external"]

# A private block the appliance is told it sits in; every address below is derived from it.
_BLOCK = "10.72.16.0/24"


def _network_config() -> dict:
    """Gateway, mask, DNS and NTP servers taken from the private block, plus a domain."""
    block = ipaddress.ip_network(_BLOCK)
    hosts = list(block.hosts())
    return {
        "SubnetGateway": str(hosts[0]),
        "SubnetMask": str(block.netmask),
        "DnsServers": [str(hosts[1]), str(hosts[2])],
        "NtpServers": [str(hosts[3])],
        "DomainName": "backup.example.com",
        "SearchDomains": ["backup.example.com", "example.com"],
    }


def _appliance_role(ctx, iam) -> str:
    """A role the service may assume for this account's appliances, holding the platform action."""
    name = ctx.unique_name("bx-appliance-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "backup-external.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnLike": {"aws:SourceArn": f"arn:*:backup-external:*:{ctx.account}:appliance:*"},
            },
        }],
    }
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "purpose", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _drop_role(iam, name))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of unexpected shape for {name!r}"
    )
    iam.put_role_policy(
        RoleName=name,
        PolicyName="appliance-platform",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "backup-external:AppliancePlatform",
                           "Resource": "*"}],
        }),
    )
    return arn


def _drop_role(iam, name: str) -> None:
    for fn in (lambda: iam.delete_role_policy(RoleName=name, PolicyName="appliance-platform"),
               lambda: iam.delete_role(RoleName=name)):
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise


def _retire_appliance(bx, arn: str) -> None:
    """Delete the appliance and wait until it reports DELETED; not-found means gone."""
    try:
        bx.delete_appliance(ApplianceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + 60
    while True:
        try:
            state = bx.get_appliance(ApplianceArn=arn)["ApplianceManagementStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if state == "DELETED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"appliance still {state!r} 60 s after DeleteAppliance")
        time.sleep(2)


def _create_appliance(ctx, bx, **request) -> dict:
    """CreateAppliance, retrying only while the new role is still propagating to the service."""
    delay = 2.0
    for attempt in range(10):
        try:
            created = bx.create_appliance(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            settling = err["Code"] == "ValidationException" and "retry in a few seconds" in err.get(
                "Message", "")
            if not settling or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 1.6, 10.0)
            continue
        ctx.on_cleanup(lambda a=created["ApplianceArn"]: _retire_appliance(bx, a))
        return created
    raise AssertionError("CreateAppliance never ran")


def _refusal(fn) -> tuple:
    """(code, message) of the error ``fn`` raises; an unexpected success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


def _default_pages(bx) -> list:
    return [item["ApplianceArn"] for page in bx.get_paginator("list_appliances").paginate()
            for item in page["Appliances"]]


@tags("axis:happy-path", "cap:c2", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """ListAppliances walked in small pages yields each appliance once and the same set the
    default paging does, each page within MaxResults; a token it never issued is refused.

    Reference: https://docs.aws.amazon.com/cli/latest/reference/backup-external/list-appliances.html
    """
    iam = ctx.client("iam")
    bx = ctx.client("backup-external")
    role_arn = _appliance_role(ctx, iam)
    own = set()
    for _ in range(3):
        created = _create_appliance(
            ctx, bx,
            ApplianceName=ctx.unique_name("bx-page-"),
            EnvironmentType="EC2",
            ApplianceIamRoleArn=role_arn,
            NodeFaultTolerance=1,
            NetworkConfiguration=_network_config(),
            ClientToken=str(uuid.uuid4()),
            Tags={"purpose": CHECK},
        )
        assert re.fullmatch(
            rf"arn:aws[a-z-]*:backup-external:{ctx.region}:{ctx.account}:appliance:[0-9a-f-]{{36}}",
            created["ApplianceArn"],
        ), "CreateAppliance returned an ApplianceArn that is not an appliance ARN of this account"
        own.add(created["ApplianceArn"])

    deadline = time.monotonic() + 60
    while True:
        unpaged = _default_pages(bx)
        if own <= set(unpaged):
            break
        if time.monotonic() > deadline:
            raise AssertionError(f"{len(own - set(unpaged))} created appliance(s) never listed")
        time.sleep(2)

    # Pages small enough to split the listing, with the walk held to about 30 calls.
    size = max(1, -(-len(unpaged) // 30))
    walked, pages, token = [], 0, None
    while True:
        page = bx.list_appliances(MaxResults=size, **({"NextToken": token} if token else {}))
        pages += 1
        assert len(page["Appliances"]) <= size, (
            f"page {pages} held {len(page['Appliances'])} items with MaxResults={size}"
        )
        walked.extend(item["ApplianceArn"] for item in page["Appliances"])
        token = page.get("NextToken")
        if not token:
            break
        assert pages < 60, f"the paged walk had not ended after {pages} pages of {size}"

    assert pages > 1, f"{len(unpaged)} appliances fit one page of MaxResults={size}"
    repeats = len(walked) - len(set(walked))
    assert repeats == 0, f"the paged walk returned {repeats} appliance(s) more than once"
    assert own <= set(walked), f"{len(own - set(walked))} created appliance(s) missing from the pages"
    # A default walk taken right after the small-page one lists exactly the same appliances.
    settled = set(_default_pages(bx))
    assert set(walked) == settled, (
        f"the small-page walk lists {len(set(walked) - settled)} appliance(s) the default walk does "
        f"not, and misses {len(settled - set(walked))} it does"
    )

    forged = "cGFnZS10b2tlbi1uZXZlci1pc3N1ZWQ="
    got = _refusal(lambda: bx.list_appliances(MaxResults=size, NextToken=forged))
    assert got == ("ValidationException", "Invalid NextToken"), f"an unissued token gave {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
