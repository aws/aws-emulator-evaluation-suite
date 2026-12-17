"""create-appliance-role-without-platform-permission-rejected."""
from __future__ import annotations

import ipaddress
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-appliance-role-without-platform-permission-rejected"
GROUP = "appliance-role"
SERVICES = ["backup-external"]

_MISSING_PERMISSION = (
    "Appliance IAM Role does not have the backup-external:AppliancePlatform permission. "
    "Grant it and retry in a few seconds."
)
_NOT_ASSUMABLE = (
    "Appliance IAM Role cannot be assumed by AWS Backup External. "
    "Update its trust policy and retry in a few seconds."
)
_SUBNET = ipaddress.ip_network("192.0.2.0/24")
_NETWORK = {
    "SubnetGateway": str(_SUBNET[1]),
    "SubnetMask": str(_SUBNET.netmask),
    "DnsServers": ["192.0.2.53"],
    "NtpServers": ["169.254.169.123"],
}


def _refusal(fn):
    """(code, message, status) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        status = exc.response.get("ResponseMetadata", {}).get("HTTPStatusCode")
        return err.get("Code"), err.get("Message"), status
    raise AssertionError(f"expected a refusal, but the call succeeded with keys {sorted(result)!r}")


def _teardown(undo, *not_found):
    """A cleanup that returns only when ``undo`` succeeds or names the resource as gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _wait_for(read, done, what, ctx, floor_s=30.0):
    """Poll ``read`` until ``done(result)``; raise naming ``what`` and the last value otherwise."""
    left = ctx.time_left()
    budget = max(floor_s, (left - 60.0) / 2) if left is not None else 120.0
    deadline = time.monotonic() + budget
    delay = 0.5
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} did not hold within {budget:.0f}s; last read {last!r}")
        time.sleep(delay)
        delay = min(delay * 2, 2.0)


def _listed_names(bke):
    names = {}
    for page in bke.get_paginator("list_appliances").paginate():
        for item in page["Appliances"]:
            names[item["ApplianceArn"]] = item
    return names


def _delete_appliance(bke, arn):
    """Delete ``arn`` and wait for DELETED; Force is accepted only from DISCONNECTED or DELETE_FAILED."""
    state = bke.get_appliance(ApplianceArn=arn)["ApplianceManagementStatus"]
    if state == "DELETED":
        return
    bke.delete_appliance(ApplianceArn=arn, Force=state in ("DISCONNECTED", "DELETE_FAILED"))
    for attempt in range(10):
        state = bke.get_appliance(ApplianceArn=arn)["ApplianceManagementStatus"]
        if state == "DELETED":
            return
        time.sleep(min(2 ** attempt * 0.5, 8.0))
    raise AssertionError(f"appliance teardown never reached DELETED; last state {state!r}")


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "concern:representation", "plane:control")
def run(ctx) -> None:
    """CreateAppliance refuses a role lacking backup-external:AppliancePlatform and creates nothing;
    once granted, the identical call yields a PENDING appliance whose name and tags change
    through UpdateAppliance, TagResource and UntagResource, and DeleteAppliance ends it DELETED.

    Reference: https://docs.aws.amazon.com/aws-backup/latest/devguide/appliance-deploy.html
    Reference: https://docs.aws.amazon.com/aws-backup/latest/devguide/security-iam-awsmanpol.html
    """
    iam = ctx.client("iam")
    bke = ctx.client("backup-external")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]
    account, region = ctx.account, ctx.region

    role = ctx.unique_name("sim2real-behav-bke-role-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "backup-external.amazonaws.com"},
            "Action": ["sts:AssumeRole", "sts:TagSession"],
            "Condition": {
                "StringEquals": {"aws:SourceAccount": account},
                "ArnLike": {
                    "aws:SourceArn": f"arn:{partition}:backup-external:{region}:{account}:appliance:*"
                },
            },
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))

    def grant(actions):
        iam.put_role_policy(
            RoleName=role,
            PolicyName="appliance",
            PolicyDocument=json.dumps({
                "Version": "2012-10-17",
                "Statement": [{"Effect": "Allow", "Action": actions, "Resource": "*"}],
            }),
        )

    grant(["cloudwatch:PutMetricData"])
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="appliance"), "NoSuchEntity"
    ))
    _wait_for(
        lambda: iam.get_role_policy(RoleName=role, PolicyName="appliance")["PolicyName"],
        lambda name: name == "appliance", "the role policy read-back", ctx,
    )

    name = ctx.unique_name("sim2real-behav-bke-")
    request = {
        "ApplianceName": name,
        "EnvironmentType": "EC2",
        "ApplianceIamRoleArn": role_arn,
        "NodeFaultTolerance": 1,
        "NetworkConfiguration": _NETWORK,
        "Tags": {"sim2real": CHECK},
    }

    def create(waited):
        """CreateAppliance, retried with backoff only while IAM propagates ``waited`` refusals."""
        for attempt in range(8):
            try:
                return bke.create_appliance(**request)
            except ClientError as exc:
                err = exc.response["Error"]
                if (err.get("Code"), err.get("Message")) not in waited or attempt == 7:
                    raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))

    # A new role's trust policy propagates first; only then is its permission evaluated.
    trust_wait = {("ValidationException", _NOT_ASSUMABLE)}

    def refused_create():
        wrongly_made = create(trust_wait)
        ctx.on_cleanup(_teardown(
            lambda a=wrongly_made["ApplianceArn"]: _delete_appliance(bke, a),
            "ResourceNotFoundException",
        ))
        return wrongly_made

    code, message, status = _refusal(refused_create)
    assert (code, message) == ("ValidationException", _MISSING_PERMISSION), (
        f"a role without the platform permission gave {code!r}: {message!r}"
    )
    assert status == 400, f"the refusal carried HTTP {status!r}, expected 400"
    leaked = [a for a in _listed_names(bke).values() if a.get("ApplianceName") == name]
    assert leaked == [], f"the refused create still produced {len(leaked)} listed appliance(s)"

    grant(["cloudwatch:PutMetricData", "backup-external:AppliancePlatform"])
    created = create(trust_wait | {("ValidationException", _MISSING_PERMISSION)})
    arn = created["ApplianceArn"]
    ctx.on_cleanup(_teardown(lambda: _delete_appliance(bke, arn), "ResourceNotFoundException"))

    prefix = f"arn:{partition}:backup-external:{region}:{account}:appliance:"
    appliance_id = arn[len(prefix):]
    assert arn.startswith(prefix) and len(appliance_id) == 36, (
        f"ApplianceArn is not an appliance ARN in this account and Region (length {len(arn)})"
    )
    assert created["ResponseMetadata"]["HTTPStatusCode"] == 201, (
        f"CreateAppliance answered HTTP {created['ResponseMetadata']['HTTPStatusCode']!r}"
    )
    # Both values are secrets: their form is asserted, their text never reported.
    token, image = created.get("ActivationToken"), created.get("Image")
    assert isinstance(token, str) and re.fullmatch(r"[A-Za-z0-9-]{8,64}", token), (
        f"ActivationToken is not an 8-64 character alphanumeric token (type {type(token).__name__}, "
        f"length {len(token) if isinstance(token, str) else None}, character classes "
        f"{sorted({'digit' if c.isdigit() else 'alpha' if c.isalpha() else repr(c) for c in str(token)})})"
    )
    assert isinstance(image, str) and re.fullmatch(r"ami-[0-9a-f]{8,17}", image), (
        f"Image for an EC2 appliance is not an AMI id (type {type(image).__name__})"
    )
    expires, made = created["ActivationTokenExpiresAt"], created["CreatedAt"]
    assert expires > made, (
        f"the activation token expires at {expires.isoformat()}, not after creation at {made.isoformat()}"
    )

    got = bke.get_appliance(ApplianceArn=arn)
    observed = {k: got.get(k) for k in (
        "ApplianceName", "EnvironmentType", "NodeFaultTolerance", "ApplianceManagementStatus",
        "ApplianceOperationMode",
    )}
    # PENDING is a resting state: it holds until an on-premises activation this check never performs.
    expected = {
        "ApplianceName": name, "EnvironmentType": "EC2", "NodeFaultTolerance": 1,
        "ApplianceManagementStatus": "PENDING", "ApplianceOperationMode": "PENDING",
    }
    assert observed == expected, f"GetAppliance returned {observed!r}, expected {expected!r}"
    assert got["ApplianceIamRoleArn"] == role_arn, "GetAppliance names a role other than the one passed"
    network = got["NetworkConfiguration"]
    assert network == _NETWORK, f"the network configuration read back as {network!r}"
    assert got.get("Tags") == {"sim2real": CHECK}, f"create-time tags read back as {got.get('Tags')!r}"
    member = _listed_names(bke).get(arn)
    assert member is not None and member.get("ApplianceName") == name, (
        f"ListAppliances does not show the new appliance by its name: {member!r}"
    )

    bke.tag_resource(ResourceArn=arn, Tags={"team": "blue", "stage": "one"})
    bke.tag_resource(ResourceArn=arn, Tags={"stage": "two"})
    want = {"sim2real": CHECK, "team": "blue", "stage": "two"}
    _wait_for(lambda: bke.list_tags(ResourceArn=arn)["Tags"], lambda t: t == want,
              f"ListTags equal to {want!r}", ctx)

    bke.untag_resource(ResourceArn=arn, TagKeys=["team"])
    want = {"sim2real": CHECK, "stage": "two"}
    _wait_for(lambda: bke.list_tags(ResourceArn=arn)["Tags"], lambda t: t == want,
              f"ListTags equal to {want!r} after UntagResource", ctx)

    renamed = f"{name}-r"
    updated = bke.update_appliance(ApplianceArn=arn, ApplianceName=renamed)
    assert (updated["ApplianceArn"], updated.get("ApplianceName")) == (arn, renamed), (
        f"UpdateAppliance echoed name {updated.get('ApplianceName')!r} for its appliance"
    )
    after = _wait_for(lambda: bke.get_appliance(ApplianceArn=arn),
                      lambda g: g["ApplianceName"] == renamed, "the renamed appliance read-back", ctx)
    # Still unactivated, so the rename leaves both statuses at their PENDING resting state.
    assert (after["ApplianceManagementStatus"], after["ApplianceOperationMode"]) == ("PENDING", "PENDING"), (
        f"renaming moved the appliance to {after['ApplianceManagementStatus']!r}/"
        f"{after['ApplianceOperationMode']!r}"
    )

    deleted = bke.delete_appliance(ApplianceArn=arn)
    assert deleted["ApplianceManagementStatus"] in ("DELETING", "DELETED"), (
        f"DeleteAppliance answered status {deleted['ApplianceManagementStatus']!r}"
    )
    _wait_for(lambda: bke.get_appliance(ApplianceArn=arn)["ApplianceManagementStatus"],
              lambda s: s == "DELETED", "the appliance reaching DELETED", ctx)

    code, message, status = _refusal(
        lambda: bke.update_appliance(ApplianceArn=arn, ApplianceName=name)
    )
    assert code == "ConflictException", f"renaming a deleted appliance gave {code!r}"
    text = message or ""
    assert (
        text.startswith("Cannot update appliance ")
        and text.endswith("DELETED; must be AVAILABLE.")
        and appliance_id in text
    ), "the deleted-appliance refusal does not name this appliance and its DELETED state"
    assert status == 409, f"the deleted-appliance refusal carried HTTP {status!r}, expected 409"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
