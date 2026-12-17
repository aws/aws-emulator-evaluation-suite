"""pending-appliance-rename-tags-and-delete-lifecycle."""
from __future__ import annotations

import ipaddress
import json
import re
import time
import uuid
from datetime import datetime, timezone

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "pending-appliance-rename-tags-and-delete-lifecycle"
GROUP = "appliance-lifecycle"
SERVICES = ["backup-external"]

_OFFICE_NET = "192.168.40.0/26"
_APPLIANCE_ID = re.compile(
    r"^arn:aws[a-z0-9-]{0,30}:backup-external:[a-z0-9-]{1,30}:[0-9]{12}:appliance:([a-zA-Z0-9-]{36})$"
)
# CreateAppliance answers these until IAM has propagated a new role's trust and policy.
_IAM_SETTLING = {
    "Appliance IAM Role cannot be assumed by AWS Backup External. "
    "Update its trust policy and retry in a few seconds.",
    "Appliance IAM Role does not have the backup-external:AppliancePlatform permission. "
    "Grant it and retry in a few seconds.",
}


def _undo(fn, *missing: str):
    """A cleanup for ``fn`` that tolerates only the resource's own not-found codes."""

    def call() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in missing:
                raise

    return call


def _refused(fn) -> tuple:
    """(code, message) of the refusal ``fn`` meets; a success raises."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _addresses() -> dict:
    net = ipaddress.ip_network(_OFFICE_NET)
    first = net.network_address
    return {
        "SubnetGateway": str(first + 1),
        "SubnetMask": str(net.netmask),
        "DnsServers": [str(first + 53)],
        "NtpServers": [str(first + 61)],
    }


def _until(read, ok, what: str, ctx):
    """Poll ``read()`` until ``ok(value)``; raise naming ``what`` when the time runs out."""
    left = ctx.time_left()
    stop = time.monotonic() + (min(left, 120.0) if left is not None else 120.0)
    while True:
        value = read()
        if ok(value):
            return value
        if time.monotonic() > stop:
            raise AssertionError(f"{what}: last read {value!r}")
        time.sleep(2)


def _drop_appliance(bx, arn: str, ctx) -> None:
    try:
        bx.delete_appliance(ApplianceArn=arn)
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    _until(
        lambda: bx.get_appliance(ApplianceArn=arn)["ApplianceManagementStatus"],
        lambda s: s == "DELETED",
        "appliance never reached DELETED",
        ctx,
    )


@tags("axis:happy-path", "cap:c1", "concern:representation", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A PENDING appliance takes a rename, tag changes and agent-upgrade settings, has no nodes,
    issues an unexpired activation token, and once deleted reads as DELETED and refuses a rename.
    """
    iam = ctx.client("iam")
    bx = ctx.client("backup-external")
    part = iam.meta.partition
    role_name = ctx.unique_name("sim2real-behav-bxl-")
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "backup-external.amazonaws.com"},
                "Action": ["sts:AssumeRole", "sts:TagSession"],
                "Condition": {
                    "StringEquals": {"aws:SourceAccount": ctx.account},
                    "ArnLike": {
                        "aws:SourceArn": f"arn:{part}:backup-external:*:{ctx.account}:appliance:*"
                    },
                },
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_undo(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="appliance",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Action": ["backup-external:AppliancePlatform", "cloudwatch:PutMetricData"],
                "Resource": "*",
            }],
        }),
    )
    ctx.on_cleanup(_undo(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="appliance"), "NoSuchEntity"
    ))

    first_name = ctx.unique_name("sim2real-behav-bxl-")
    created = None
    for attempt in range(8):
        try:
            created = bx.create_appliance(
                ApplianceName=first_name, EnvironmentType="EC2", ApplianceIamRoleArn=role_arn,
                NodeFaultTolerance=1, NetworkConfiguration=_addresses(),
                ClientToken=str(uuid.uuid4()), Tags={"sim2real": CHECK, "team": "storage"},
            )
            break
        except ClientError as exc:
            if exc.response["Error"].get("Message") not in _IAM_SETTLING:
                raise
            time.sleep(min(2 ** attempt, 16))
    assert created is not None, "CreateAppliance kept refusing the new role"
    arn = created["ApplianceArn"]
    ctx.on_cleanup(lambda a=arn: _drop_appliance(bx, a, ctx))
    match = _APPLIANCE_ID.match(arn)
    assert match, f"CreateAppliance returned an ARN of unexpected shape ({len(arn)} characters)"
    appliance_id = match.group(1)

    creds = bx.get_activation_credentials(ApplianceArn=arn)
    assert creds.get("ActivationToken"), "GetActivationCredentials returned no activation token"
    assert creds["ActivationTokenExpiresAt"] > datetime.now(timezone.utc), (
        f"the activation token already expired at {creds['ActivationTokenExpiresAt']!r}"
    )

    nodes = bx.list_nodes(ApplianceArn=arn)["Nodes"]
    assert nodes == [], f"an appliance nothing was deployed for lists {len(nodes)} node(s)"
    ghost_id = str(uuid.uuid4())
    ghost_node = f"arn:{part}:backup-external:{ctx.region}:{ctx.account}:appliance-node:{ghost_id}"
    code, message = _refused(lambda: bx.get_node(ApplianceArn=arn, NodeArn=ghost_node))
    message = message or ""
    assert code == "ResourceNotFoundException", f"reading a node the appliance never had gave {code!r}"
    assert message.startswith("Node not found: ") and message.endswith(ghost_id), (
        "the missing-node message does not read 'Node not found: <node arn>' ending in the node id "
        f"sent ({len(message)} characters)"
    )

    bx.tag_resource(ResourceArn=arn, Tags={"tier": "gold"})
    bx.untag_resource(ResourceArn=arn, TagKeys=["team"])
    tag_map = _until(
        lambda: bx.list_tags(ResourceArn=arn)["Tags"],
        lambda t: t.get("tier") == "gold" and "team" not in t,
        "ListTags never showed the added tag without the removed one",
        ctx,
    )
    assert tag_map.get("sim2real") == CHECK, f"the creation tag was lost: {sorted(tag_map)!r}"

    second_name = ctx.unique_name("sim2real-behav-bxl-renamed-")
    updated = bx.update_appliance(ApplianceArn=arn, ApplianceName=second_name)
    assert updated["ApplianceArn"] == arn, "UpdateAppliance answered for another appliance"
    read = _until(
        lambda: bx.get_appliance(ApplianceArn=arn),
        lambda a: a["ApplianceName"] == second_name,
        "GetAppliance never showed the new name",
        ctx,
    )
    assert read["ApplianceManagementStatus"] == "PENDING", (
        f"an appliance with no nodes reads as {read['ApplianceManagementStatus']!r}"
    )
    assert read["Tags"].get("tier") == "gold", f"GetAppliance tags are {sorted(read['Tags'])!r}"

    bx.put_agent_upgrade_settings(ApplianceArn=arn, EnableAutoUpgrade=True, StartHourUtc=2, EndHourUtc=5)
    window = bx.get_agent_upgrade_settings(ApplianceArn=arn)
    assert (window["EnableAutoUpgrade"], window.get("StartHourUtc"), window.get("EndHourUtc")) == (True, 2, 5), (
        f"agent upgrade settings read back as {window!r}"
    )

    gone = bx.delete_appliance(ApplianceArn=arn)
    assert gone["ApplianceArn"] == arn, "DeleteAppliance answered for another appliance"
    final = _until(
        lambda: bx.get_appliance(ApplianceArn=arn),
        lambda a: a["ApplianceManagementStatus"] == "DELETED",
        "the deleted appliance never read as DELETED",
        ctx,
    )
    assert isinstance(final.get("DeletedAt"), datetime) and final["DeletedAt"] >= final["CreatedAt"], (
        f"a DELETED appliance carries DeletedAt {final.get('DeletedAt')!r}"
    )
    code, message = _refused(lambda: bx.update_appliance(ApplianceArn=arn, ApplianceName=first_name))
    message = message or ""
    assert code == "ConflictException", f"renaming the deleted appliance gave {code!r}"
    head, tail = "Cannot update appliance ", ": appliance is in state DELETED; must be AVAILABLE."
    assert message.startswith(head) and message.endswith(tail), (
        f"the conflict message does not read '{head}<id>{tail}' ({len(message)} characters)"
    )
    assert message[len(head):-len(tail)] == appliance_id, (
        "the conflict message names an appliance id other than the deleted one"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
