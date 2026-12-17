"""pending-appliance-refuses-unknown-nodes-and-unissued-provider-arns."""
from __future__ import annotations

import ipaddress
import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pending-appliance-refuses-unknown-nodes-and-unissued-provider-arns"
GROUP = "appliance"
SERVICES = ["backup-external", "iam"]

# The appliance network sits in a documentation range.
_NET = ipaddress.ip_network("192.0.2.0/24")

# The model's ARN patterns, which a pattern-violating ARN's refusal quotes without anchors.
_PROVIDER_PATTERN = (
    "arn:aws[a-z0-9-]{0,30}:backup-external:[a-z0-9-]{1,30}:[0-9]{12}:"
    "resource-provider:[a-z0-9-]{1,30}/[a-z0-9]{1,36}")
_TARGET_PATTERN = (
    "arn:aws[a-z0-9-]{0,30}:backup-external:[a-z0-9-]{1,30}:[0-9]{12}:"
    "resource-target:[a-z0-9-]{1,30}/[a-z0-9]{1,36}")
_UUID = "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"

# CreateAppliance validates the role synchronously; these answers clear once IAM propagates.
_ROLE_NOT_READY = {
    "Appliance IAM Role cannot be assumed by AWS Backup External. "
    "Update its trust policy and retry in a few seconds.",
    "Appliance IAM Role trust policy does not allow sts:TagSession. Add it and retry in a few seconds.",
    "Appliance IAM Role does not have the backup-external:AppliancePlatform permission. "
    "Grant it and retry in a few seconds.",
}


def _refusal(fn) -> tuple:
    """(HTTP status, code, message) of the error ``fn`` raises; an acceptance fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return exc.response["ResponseMetadata"]["HTTPStatusCode"], err.get("Code"), err.get("Message")
    raise AssertionError(f"expected a refusal, but the call succeeded: {sorted(result)!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_role(ctx, iam, partition: str) -> str:
    """A role the service may assume for this account's appliances, with an inline grant."""
    name = ctx.unique_name("sim2real-bkx-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "backup-external.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
            "Condition": {
                "StringEquals": {"aws:SourceAccount": ctx.account},
                "ArnLike": {
                    "aws:SourceArn": f"arn:{partition}:backup-external:{ctx.region}:{ctx.account}:appliance:*"
                },
            },
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    grant = {
        "Version": "2012-10-17",
        "Statement": [
            # The action has no resource type, so it is granted on "*".
            {"Effect": "Allow", "Action": "backup-external:AppliancePlatform", "Resource": "*"},
            {"Effect": "Allow", "Action": "cloudwatch:PutMetricData", "Resource": "*",
             "Condition": {"StringEquals": {"cloudwatch:namespace": "AWS/Backup/Appliance"}}},
        ],
    }
    iam.put_role_policy(RoleName=name, PolicyName="appliance", PolicyDocument=json.dumps(grant))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=name, PolicyName="appliance"), "NoSuchEntity"))
    return arn


def _create_appliance(bx, name: str, role_arn: str) -> dict:
    """CreateAppliance, retried only while the new role is still propagating."""
    token = str(uuid.uuid4())
    for attempt in range(10):
        try:
            return bx.create_appliance(
                ApplianceName=name, EnvironmentType="EC2", ApplianceIamRoleArn=role_arn,
                NodeFaultTolerance=1,
                NetworkConfiguration={
                    "SubnetGateway": str(_NET[1]), "SubnetMask": str(_NET.netmask),
                    "DnsServers": [str(_NET[53])], "NtpServers": ["169.254.169.123"],
                },
                ClientToken=token, Tags={"sim2real": CHECK},
            )
        except ClientError as exc:
            err = exc.response["Error"]
            if err.get("Code") != "ValidationException" or err.get("Message") not in _ROLE_NOT_READY:
                raise
            if attempt == 9:
                raise
            time.sleep(min(1.5 * 2 ** attempt, 15))
    raise AssertionError("CreateAppliance retries exhausted")


def _status(bx, arn: str):
    """The appliance's management status, or None once GetAppliance answers not-found."""
    try:
        return bx.get_appliance(ApplianceArn=arn)["ApplianceManagementStatus"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return None
        raise


def _appliance_gone(bx, arn: str, budget_s: float):
    """Poll until the appliance reads DELETED or not-found; raises on timeout."""
    deadline = time.monotonic() + budget_s
    while True:
        status = _status(bx, arn)
        if status in (None, "DELETED"):
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"deleted appliance still reads {status!r}")
        time.sleep(2)


def _delete_appliance(bx, arn: str, budget_s: float):
    if _status(bx, arn) in (None, "DELETED"):
        return None
    bx.delete_appliance(ApplianceArn=arn)
    return _appliance_gone(bx, arn, budget_s)


def _wait_budget(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return max(30.0, min(cap_s, (left if left is not None else cap_s) - 20))


def _nodes(bx, arn: str) -> list:
    out, kw = [], {}
    while True:
        page = bx.list_nodes(ApplianceArn=arn, **kw)
        out.extend(page["Nodes"])
        if not page.get("NextToken"):
            return out
        kw = {"NextToken": page["NextToken"]}


def _providers(bx, arn: str) -> list:
    out, kw = [], {}
    while True:
        page = bx.list_resource_providers(ApplianceArn=arn, **kw)
        out.extend(page["Items"])
        if not page.get("NextToken"):
            return out
        kw = {"NextToken": page["NextToken"]}


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """VerifyNodes on a PENDING appliance refuses unknown nodes and appliances with distinct messages;
    an unissued provider or target ARN fitting the model pattern is malformed, one breaking it fails
    the pattern; nothing changes, and a deleted appliance reads DELETED and conflicts with VerifyNodes.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/devguide/appliance-deploy.html
    Reference: https://docs.aws.amazon.com/aws-backup/latest/APIReference/API_BKE_VerifyNodes.html
    """
    iam = ctx.client("iam")
    bx = ctx.client("backup-external")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    role_arn = _make_role(ctx, iam, partition)
    assert re.fullmatch(rf"arn:{partition}:iam::{ctx.account}:role/sim2real-bkx-role-[\w+=,.@-]+", role_arn), (
        "CreateRole returned an ARN not of this account's role form")
    name = ctx.unique_name("sim2real-bkx-app-")
    created = _create_appliance(bx, name, role_arn)
    app_arn = created["ApplianceArn"]
    ctx.on_cleanup(lambda: _delete_appliance(bx, app_arn, _wait_budget(ctx, 120.0)))
    prefix = f"arn:{partition}:backup-external:{ctx.region}:{ctx.account}"
    shaped = re.fullmatch(rf"{re.escape(prefix)}:appliance:({_UUID})", app_arn)
    assert shaped, "CreateAppliance returned an ARN not of this account's appliance form with a UUID id"
    app_id = shaped.group(1)

    # The token and image are secrets: graded by presence and expiry only.
    assert isinstance(created.get("ActivationToken"), str) and created["ActivationToken"], (
        "CreateAppliance returned no activation token")
    assert isinstance(created.get("Image"), str) and created["Image"], (
        "CreateAppliance returned no image for an EC2 appliance")
    assert created["ActivationTokenExpiresAt"] > created["CreatedAt"], (
        f"token expiry {created['ActivationTokenExpiresAt']!r} is not after creation "
        f"{created['CreatedAt']!r}")

    got = bx.get_appliance(ApplianceArn=app_arn)
    assert got["ApplianceManagementStatus"] == "PENDING", (
        f"an appliance with no deployed nodes reads {got['ApplianceManagementStatus']!r}")
    echoed = (got["EnvironmentType"], got["NodeFaultTolerance"], got["ApplianceName"] == name)
    assert echoed == ("EC2", 1, True), f"GetAppliance echoed (type, tolerance, same name) {echoed!r}"
    assert got["ApplianceIamRoleArn"] == role_arn, "GetAppliance names a different role than was passed"
    tags_read = bx.list_tags(ResourceArn=app_arn)["Tags"]
    assert tags_read.get("sim2real") == CHECK, f"ListTags returned {tags_read!r}"
    assert _nodes(bx, app_arn) == [], "a new PENDING appliance already lists nodes"

    node_id = str(uuid.uuid4())
    node_arn = f"{prefix}:appliance-node:{node_id}"
    got = _refusal(lambda: bx.verify_nodes(ApplianceArn=app_arn, NodeArns=[node_arn]))
    assert got[:2] == (404, "ResourceNotFoundException"), (
        f"VerifyNodes of a node the appliance never discovered answered {got[:2]!r}")
    assert got[2].startswith("Node ") and got[2].endswith(" not found.") and node_id in got[2], (
        f"the unknown-node refusal reads {got[2]!r}, expected 'Node <requested id> not found.'")

    other_id = str(uuid.uuid4())
    got = _refusal(lambda: bx.verify_nodes(
        ApplianceArn=f"{prefix}:appliance:{other_id}", NodeArns=[node_arn]))
    assert got[:2] == (404, "ResourceNotFoundException"), (
        f"VerifyNodes on an appliance that does not exist answered {got[:2]!r}")
    assert got[2].startswith("Appliance not found: ") and got[2].endswith(other_id), (
        f"the unknown-appliance refusal reads {got[2]!r}, expected 'Appliance not found: <requested id>'")

    got = _refusal(lambda: bx.verify_nodes(ApplianceArn=app_arn, NodeArns=[]))
    assert got == (400, "ValidationException", "NodeArns must not be null or empty"), (
        f"VerifyNodes with no node ARNs answered {got!r}")

    # Each ARN pair differs only in its id: a hex id fits the model's pattern, a dashed UUID breaks it.
    def pair(kind: str, type_seg: str) -> tuple:
        return (f"{prefix}:{kind}:{type_seg}/{uuid.uuid4().hex}",
                f"{prefix}:{kind}:{type_seg}/{uuid.uuid4()}")

    malformed = (400, "ValidationException", "Malformed resource ARN.")
    constraint = ("1 validation error detected: Value at 'arn' failed to satisfy constraint: "
                  "Member must satisfy regular expression pattern: ")
    provider_ok, provider_bad = pair("resource-provider", "vmware-vcenter")
    target_ok, target_bad = pair("resource-target", "vmware-vm")
    for op, call, fits, breaks, pattern in (
        ("StartResourceProviderSync", lambda a: bx.start_resource_provider_sync(Arn=a),
         provider_ok, provider_bad, _PROVIDER_PATTERN),
        ("StartResourceProviderAgentUpgrade", lambda a: bx.start_resource_provider_agent_upgrade(Arn=a),
         provider_ok, provider_bad, _PROVIDER_PATTERN),
        ("StartResourceProviderMigration", lambda a: bx.start_resource_provider_migration(
            Arn=a, DestinationApplianceArn=app_arn), provider_ok, provider_bad, _PROVIDER_PATTERN),
        ("DeleteResourceTarget", lambda a: bx.delete_resource_target(Arn=a),
         target_ok, target_bad, _TARGET_PATTERN),
    ):
        got = _refusal(lambda: call(fits))
        assert got == malformed, f"{op} on a pattern-fitting ARN AWS never issued answered {got!r}"
        got = _refusal(lambda: call(breaks))
        assert got == (400, "ValidationException", constraint + pattern), (
            f"{op} on an ARN whose id breaks the model pattern answered {got!r}")

    assert _nodes(bx, app_arn) == [], "a refused VerifyNodes left a node on the appliance"
    assert _providers(bx, app_arn) == [], "a refused migration left a provider on the appliance"
    after = bx.get_appliance(ApplianceArn=app_arn)["ApplianceManagementStatus"]
    assert after == "PENDING", f"the refused calls moved the appliance to {after!r}"

    final = _delete_appliance(bx, app_arn, _wait_budget(ctx, 180.0))
    assert final == "DELETED", f"a deleted appliance reads {final!r}, expected the DELETED record"
    got = _refusal(lambda: bx.verify_nodes(ApplianceArn=app_arn, NodeArns=[node_arn]))
    assert got[:2] == (409, "ConflictException"), f"VerifyNodes on the deleted appliance answered {got[:2]!r}"
    msg = got[2]
    assert (msg.startswith("Cannot verify nodes for appliance ")
            and msg.endswith(": appliance is in state DELETED.") and app_id in msg), (
        "the conflict does not read 'Cannot verify nodes for appliance <id>: appliance is in state "
        f"DELETED.' (names the appliance id: {app_id in msg})")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
