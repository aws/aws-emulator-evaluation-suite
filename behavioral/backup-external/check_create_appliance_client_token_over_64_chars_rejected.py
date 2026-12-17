"""create-appliance-client-token-over-64-chars-rejected."""
from __future__ import annotations

import datetime
import ipaddress
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'create-appliance-client-token-over-64-chars-rejected'
GROUP = 'appliance-validation'
SERVICES = ['backup-external']

_SITE_CIDR = "10.20.30.0/24"
_ARN = re.compile(r"^arn:aws[a-z-]*:backup-external:[a-z0-9-]+:\d{12}:appliance:[a-zA-Z0-9-]{36}$")
_ROLE_NAME_RE = re.compile(r"^arn:aws[a-z-]*:iam::\d{12}:role/")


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


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; a success raises instead."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err.get("Message", "")
    raise AssertionError(f"expected a refusal, but the call succeeded with keys {sorted(result)!r}")


def _network() -> dict:
    """Gateway, mask, DNS and NTP addresses taken from one private site subnet."""
    net = ipaddress.ip_network(_SITE_CIDR)
    return {
        "SubnetGateway": str(net.network_address + 1),
        "SubnetMask": str(net.netmask),
        "DnsServers": [str(net.network_address + 2)],
        "NtpServers": [str(net.network_address + 3)],
    }


def _make_role(ctx, iam) -> str:
    name = ctx.unique_name("sim2real-behav-bex-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "backup-external.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
            "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert _ROLE_NAME_RE.match(arn), f"CreateRole returned an ARN of unexpected shape: {arn!r}"
    appliance_role = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "backup-external:AppliancePlatform",
                # The action has no resource type, so it is granted on "*".
                "Resource": "*",
            },
            {
                "Effect": "Allow",
                "Action": "cloudwatch:PutMetricData",
                "Resource": "*",
                "Condition": {"StringEquals": {"cloudwatch:namespace": "AWS/Backup/Appliance"}},
            },
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="appliance-platform",
                        PolicyDocument=json.dumps(appliance_role))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="appliance-platform"),
        "NoSuchEntity",
    ))
    return arn


# Both refusals end "retry in a few seconds": IAM has not yet propagated the new role or policy.
_ROLE_NOT_YET = (
    "Appliance IAM Role cannot be assumed by AWS Backup External.",
    "Appliance IAM Role does not have the backup-external:AppliancePlatform permission.",
)


def _once_role_assumable(fn):
    """Retry ``fn`` while a just-created role is not yet assumable (IAM propagation)."""
    delay = 2.0
    for attempt in range(8):
        try:
            return fn()
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 7 or not (
                err["Code"] == "ValidationException"
                and err.get("Message", "").startswith(_ROLE_NOT_YET)
            ):
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _delete_appliance(bex, arn: str, budget_s: float) -> None:
    """Delete the appliance and poll until it reads as gone or DELETED."""
    try:
        bex.delete_appliance(ApplianceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    deadline = time.monotonic() + budget_s
    delay = 1.0
    while True:
        try:
            status = bex.get_appliance(ApplianceArn=arn)["ApplianceManagementStatus"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"appliance still {status!r} after {budget_s:.0f}s of deletion")
        time.sleep(delay)
        delay = min(delay * 2, 2.0)


def _names_listed(bex) -> set[str]:
    names = set()
    for page in bex.get_paginator("list_appliances").paginate():
        names.update(a.get("ApplianceName", "") for a in page["Appliances"])
    return names


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateAppliance accepts a ClientToken of exactly 64 characters and refuses one of 65
    with a ValidationException, creating nothing for the refused request.
    """
    iam = ctx.client("iam")
    bex = ctx.client("backup-external")
    role_arn = _make_role(ctx, iam)
    refused_name = ctx.unique_name("sim2real-behav-bex-refused-")
    kept_name = ctx.unique_name("sim2real-behav-bex-")
    left = ctx.time_left()
    budget = 240.0 if left is None else max(30.0, min(240.0, left / 3))

    def create(name: str, token: str):
        return bex.create_appliance(
            ApplianceName=name, EnvironmentType="EC2", ApplianceIamRoleArn=role_arn,
            NodeFaultTolerance=1, NetworkConfiguration=_network(), ClientToken=token,
            Tags={"sim2real": CHECK},
        )

    over = "t" * 65
    got = _refusal(lambda: create(refused_name, over))
    assert got == (
        "ValidationException",
        "1 validation error detected: Value at 'clientToken' failed to satisfy constraint: "
        "Member must have length less than or equal to 64",
    ), f"a 65-character ClientToken was refused with {got!r}"

    at_limit = (kept_name + "-" + "k" * 64)[:64]
    made = _once_role_assumable(lambda: create(kept_name, at_limit))
    arn = made["ApplianceArn"]
    ctx.on_cleanup(lambda a=arn: _delete_appliance(bex, a, budget))
    assert _ARN.match(arn), f"CreateAppliance returned an ARN of unexpected shape: {arn!r}"
    assert made.get("ActivationToken"), "CreateAppliance returned no activation token"
    expires = made["ActivationTokenExpiresAt"]
    assert isinstance(expires, datetime.datetime) and expires > made["CreatedAt"], (
        f"activation token expiry {expires!r} is not after creation {made['CreatedAt']!r}"
    )

    read = bex.get_appliance(ApplianceArn=arn)
    assert (read["ApplianceName"], read["ApplianceManagementStatus"]) == (kept_name, "PENDING"), (
        f"GetAppliance read {read['ApplianceName']!r} in {read['ApplianceManagementStatus']!r}"
    )
    listed = _names_listed(bex)
    assert kept_name in listed and refused_name not in listed, (
        f"listing holds the accepted appliance: {kept_name in listed!r}, "
        f"the refused one: {refused_name in listed!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
