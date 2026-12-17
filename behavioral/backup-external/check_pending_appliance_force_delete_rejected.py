"""pending-appliance-force-delete-rejected."""
from __future__ import annotations

import datetime
import ipaddress
import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pending-appliance-force-delete-rejected"
GROUP = "appliances"
SERVICES = ["backup-external"]

# The appliance network is the documentation range; the mask is that network's own.
_SUBNET = ipaddress.IPv4Network("192.0.2.0/24")
_NETWORK = {
    "SubnetGateway": str(_SUBNET.network_address + 1),
    "SubnetMask": str(_SUBNET.netmask),
    "DnsServers": ["192.0.2.53"],
    "NtpServers": ["169.254.169.123"],
    "DomainName": "nodes.example",
    "SearchDomains": ["nodes.example"],
}


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success raises, naming what came back."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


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


def _budget(ctx, cap_s: float, floor_s: float = 30.0) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(floor_s, min(cap_s, left - 20.0))


def _listed(bke, arn: str):
    """The ListAppliances entry for ``arn``, read across every page, or None."""
    token = None
    while True:
        kwargs = {"MaxResults": 100}
        if token:
            kwargs["NextToken"] = token
        page = bke.list_appliances(**kwargs)
        for item in page["Appliances"]:
            if item["ApplianceArn"] == arn:
                return item
        token = page.get("NextToken")
        if not token:
            return None


def _gone(bke, arn: str, budget_s: float):
    """Poll GetAppliance until the appliance reads DELETED or not found; that last answer."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            got = bke.get_appliance(ApplianceArn=arn)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return ("not-found", exc.response["Error"].get("Message"))
            raise
        if got["ApplianceManagementStatus"] == "DELETED":
            return ("deleted", got)
        if time.monotonic() > deadline:
            raise AssertionError(
                f"appliance still {got['ApplianceManagementStatus']!r} after {budget_s:.0f}s"
            )
        time.sleep(2)


def _delete_and_wait(ctx, bke, arn: str) -> None:
    bke.delete_appliance(ApplianceArn=arn)
    _gone(bke, arn, _budget(ctx, 240.0))


def _create_with_role(bke, request: dict):
    """CreateAppliance, retried while a fresh role is not yet assumable (IAM propagation)."""
    for attempt in range(8):
        try:
            return bke.create_appliance(**request)
        except ClientError as exc:
            err = exc.response["Error"]
            if attempt == 7 or err["Code"] != "ValidationException" or "role" not in err.get(
                "Message", ""
            ).lower():
                raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A PENDING appliance refuses a forced delete, which applies only to DISCONNECTED or
    DELETE_FAILED appliances, and stays readable and listed; a plain delete then removes it.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/devguide/appliance-delete.html
    Reference: https://docs.aws.amazon.com/aws-backup/latest/devguide/appliance-deploy.html
    """
    iam = ctx.client("iam")
    bke = ctx.client("backup-external")
    role_name = ctx.unique_name("sim2real-behav-bke-role-")
    name = ctx.unique_name("sim2real-behav-bke-")

    trust = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": {"Service": "backup-external.amazonaws.com"},
                "Action": ["sts:AssumeRole", "sts:TagSession"],
                "Condition": {
                    "StringEquals": {"aws:SourceAccount": ctx.account},
                    "ArnLike": {
                        "aws:SourceArn": f"arn:aws:backup-external:*:{ctx.account}:appliance:*"
                    },
                },
            }
        ],
    }
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    # The action carries no resource type, so it is granted on "*".
    platform = {
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "backup-external:AppliancePlatform", "Resource": "*"}
        ],
    }
    iam.put_role_policy(
        RoleName=role_name, PolicyName="appliance-platform", PolicyDocument=json.dumps(platform)
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="appliance-platform"),
            "NoSuchEntity",
        )
    )

    request = {
        "ApplianceName": name,
        "EnvironmentType": "EC2",
        "ApplianceIamRoleArn": role_arn,
        "NodeFaultTolerance": 1,
        "NetworkConfiguration": _NETWORK,
        "Tags": {"sim2real": CHECK, "tier": "lab"},
    }
    created = _create_with_role(bke, request)
    arn = created["ApplianceArn"]
    ctx.on_cleanup(
        _teardown(lambda a=arn: _delete_and_wait(ctx, bke, a), "ResourceNotFoundException")
    )

    prefix = f"arn:aws:backup-external:{ctx.region}:{ctx.account}:appliance:"
    assert arn.startswith(prefix) and len(arn) == len(prefix) + 36, (
        f"ApplianceArn has shape {arn.replace(ctx.account, '<account>')!r}, expected {prefix}<36 chars>"
    )
    assert bool(created.get("ActivationToken")), "CreateAppliance returned no ActivationToken"
    assert bool(created.get("Image")), "CreateAppliance returned no Image for an EC2 appliance"
    created_at = created["CreatedAt"]
    expires_at = created["ActivationTokenExpiresAt"]
    assert isinstance(created_at, datetime.datetime) and isinstance(expires_at, datetime.datetime), (
        f"timestamps are {type(created_at).__name__} and {type(expires_at).__name__}"
    )
    assert expires_at > created_at, (
        f"ActivationTokenExpiresAt {expires_at.isoformat()} is not after CreatedAt "
        f"{created_at.isoformat()}"
    )

    got = bke.get_appliance(ApplianceArn=arn)
    observed = {
        "ApplianceArn": got["ApplianceArn"] == arn,
        "ApplianceName": got["ApplianceName"],
        "EnvironmentType": got["EnvironmentType"],
        "ApplianceIamRoleArn": got["ApplianceIamRoleArn"] == role_arn,
        "NodeFaultTolerance": got["NodeFaultTolerance"],
        "ApplianceManagementStatus": got["ApplianceManagementStatus"],
        "ApplianceOperationMode": got["ApplianceOperationMode"],
        "NetworkConfiguration": got["NetworkConfiguration"],
        "Tags": got.get("Tags"),
        "CreatedAt": got["CreatedAt"] == created_at,
    }
    expected = {
        "ApplianceArn": True,
        "ApplianceName": name,
        "EnvironmentType": "EC2",
        "ApplianceIamRoleArn": True,
        "NodeFaultTolerance": 1,
        "ApplianceManagementStatus": "PENDING",
        "ApplianceOperationMode": "PENDING",
        "NetworkConfiguration": _NETWORK,
        "Tags": {"sim2real": CHECK, "tier": "lab"},
        "CreatedAt": True,
    }
    assert observed == expected, f"GetAppliance read back {observed!r}, expected {expected!r}"

    item = _listed(bke, arn)
    assert item is not None, "ListAppliances does not list the appliance it just created"
    summary = {
        k: item.get(k)
        for k in ("ApplianceName", "EnvironmentType", "ApplianceManagementStatus",
                  "ApplianceOperationMode")
    }
    assert summary == {
        "ApplianceName": name,
        "EnvironmentType": "EC2",
        "ApplianceManagementStatus": "PENDING",
        "ApplianceOperationMode": "PENDING",
    }, f"ListAppliances summarised the appliance as {summary!r}"

    code, message = _refusal(lambda: bke.delete_appliance(ApplianceArn=arn, Force=True))
    appliance_id = arn.rsplit(":", 1)[1]
    assert code == "ValidationException", (
        f"a forced delete of a PENDING appliance answered code {code!r}, expected ValidationException"
    )
    # Stable text around the appliance id: the states a forced delete needs, and the one it is in.
    assert (
        message.startswith("Cannot force delete appliance ")
        and message.endswith(
            ": force is only allowed when the appliance is in DISCONNECTED or DELETE_FAILED "
            "state, but it is in state PENDING."
        )
        and appliance_id in message
    ), f"the forced-delete refusal message reads {message!r}"

    after = bke.get_appliance(ApplianceArn=arn)
    assert after["ApplianceManagementStatus"] == "PENDING" and "DeletedAt" not in after, (
        f"after the refused forced delete the appliance reads "
        f"{after['ApplianceManagementStatus']!r}, DeletedAt present: {'DeletedAt' in after!r}"
    )
    assert _listed(bke, arn) is not None, "the refused forced delete removed the appliance from the list"

    deleted = bke.delete_appliance(ApplianceArn=arn)
    assert deleted["ApplianceArn"] == arn, "DeleteAppliance echoed a different ApplianceArn"
    assert deleted["ApplianceManagementStatus"] == "DELETED", (
        f"DeleteAppliance of an appliance with no nodes answered "
        f"{deleted['ApplianceManagementStatus']!r}"
    )

    kind, final = _gone(bke, arn, _budget(ctx, 240.0))
    assert kind == "deleted", f"after the delete GetAppliance answered {kind}"
    assert final.get("DeletedAt") is not None and final["DeletedAt"] >= final["CreatedAt"], (
        f"the deleted appliance carries DeletedAt {final.get('DeletedAt')!r}"
    )
    # The deleted record stays listed; poll until the list reports its terminal status.
    deadline = time.monotonic() + _budget(ctx, 60.0)
    while True:
        listed = _listed(bke, arn)
        status = None if listed is None else listed["ApplianceManagementStatus"]
        if status == "DELETED" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert status == "DELETED", f"after the delete ListAppliances shows the appliance as {status!r}"
    assert listed.get("DeletedAt") is not None, "the listed deleted appliance carries no DeletedAt"
    again = bke.delete_appliance(ApplianceArn=arn)
    assert (again["ApplianceArn"] == arn, again["ApplianceManagementStatus"]) == (True, "DELETED"), (
        f"a second delete of the deleted appliance answered {again['ApplianceManagementStatus']!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
