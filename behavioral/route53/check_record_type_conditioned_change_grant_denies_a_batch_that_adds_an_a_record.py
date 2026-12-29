"""record-type-conditioned-change-grant-denies-a-batch-that-adds-an-a-record."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "record-type-conditioned-change-grant-denies-a-batch-that-adds-an-a-record"
GROUP = "authorization"
SERVICES = ["route53"]

_TYPE_CONDITION = "route53:ChangeResourceRecordSetsRecordTypes"
_INLINE = "zone-change-by-type"
# AWS may append a link to the request's authorization details; that tail is matched, not built.
_DETAILS_TAIL = re.compile(
    r"\. Go to https://\S+#/authorization-details/(?P<auth>\w+) for complete details, or call "
    r"the GetRequestAuthorizationDetails API with the following authorization id: (?P=auth)\Z"
)


def _shaped(value, pattern, what):
    """``value`` once it matches ``pattern`` whole; a malformed identifier fails here."""
    assert re.fullmatch(pattern, value or ""), f"{what} {value!r} does not match {pattern}"
    return value


def _change_id(info):
    """The change id of a ChangeInfo, checked for its ``/change/C...`` shape."""
    return _shaped(info["Id"], r"/change/C[A-Z0-9]+", "change id")


def _teardown(undo, *not_found):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _bounded(ctx, cap_s):
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 30.0))


def _after_grant(ctx, fn):
    """Run ``fn``, retrying only AccessDenied while a new IAM grant becomes visible."""
    deadline = time.monotonic() + _bounded(ctx, 200.0)
    pause = 2.0
    for _ in range(9):
        try:
            return fn()
        except ClientError as exc:
            propagating = exc.response["Error"]["Code"] == "AccessDenied"
            if not propagating or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 30.0)
    return fn()


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; an unexpected success fails."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the batch to be denied, but it was accepted: {result!r}")


def _drop_vpc(ec2, vpc_id):
    """Delete the VPC, waiting out a zone association that is still being released."""
    pause = 2.0
    for attempt in range(8):
        try:
            ec2.delete_vpc(VpcId=vpc_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "DependencyViolation" or attempt == 7:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 15.0)


def _records(r53, zone_id, apex):
    """``{(name, type): sorted values}`` for every record set below the apex."""
    out = {}
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rrset in page["ResourceRecordSets"]:
            if rrset["Name"] != apex:
                out[(rrset["Name"], rrset["Type"])] = sorted(
                    v["Value"] for v in rrset.get("ResourceRecords", [])
                )
    return out


def _empty_then_delete(r53, zone_id, apex):
    """Delete the zone's own record sets, then the zone."""
    doomed = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        doomed += [
            {"Action": "DELETE", "ResourceRecordSet": rrset}
            for rrset in page["ResourceRecordSets"] if rrset["Name"] != apex
        ]
    if doomed:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": doomed})
    r53.delete_hosted_zone(Id=zone_id)


def _settle(ctx, r53, change_id):
    """Poll GetChange until INSYNC; raise at the deadline."""
    cap = _bounded(ctx, 120.0)
    deadline = time.monotonic() + cap
    while True:
        status = r53.get_change(Id=change_id)["ChangeInfo"]["Status"]
        if status == "INSYNC":
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"change {change_id!r} still reads {status!r} after {cap:.0f}s")
        time.sleep(2.0)


def _grant(partition, zone_id, types):
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Action": "route53:ChangeResourceRecordSets",
        "Resource": f"arn:{partition}:route53:::hostedzone/{zone_id}",
        "Condition": {"ForAllValues:StringEquals": {_TYPE_CONDITION: types}},
    }]})


def _granted_client(ctx, iam, sts, partition, zone_id, types):
    """A role of this account allowed record changes of ``types`` only, and a Route 53 client as it."""
    role = ctx.unique_name("sim2real-typegrant-")[:64]
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]})
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=trust, Tags=[{"Key": "sim2real", "Value": CHECK}]
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda r=role: iam.delete_role(RoleName=r), "NoSuchEntity"))
    _shaped(role_arn, r"arn:[^:]+:iam::\d{12}:role/" + re.escape(role), "role ARN")
    iam.put_role_policy(
        RoleName=role, PolicyName=_INLINE, PolicyDocument=_grant(partition, zone_id, types)
    )
    ctx.on_cleanup(_teardown(
        lambda r=role: iam.delete_role_policy(RoleName=r, PolicyName=_INLINE), "NoSuchEntity"
    ))
    session = ctx.unique_name("typegrant")[:64]
    creds = _after_grant(
        ctx, lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=session)
    )["Credentials"]
    client = ctx.client("route53", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })
    return role, session, client


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A change grant conditioned on the TXT record type allows a TXT-only batch, but a batch that also
    creates an A record is AccessDenied whole and changes nothing; the identical batch from a role
    whose condition lists TXT and A is applied.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/specifying-conditions-route53.html
    """
    r53 = ctx.client("route53")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    partition = sts.get_caller_identity()["Arn"].split(":")[1]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.89.0.0/16",
        TagSpecifications=[{"ResourceType": "vpc", "Tags": [
            {"Key": "Name", "Value": ctx.unique_name("sim2real-typegrant-vpc-")},
            {"Key": "sim2real", "Value": CHECK},
        ]}],
    )["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda v=vpc_id: _drop_vpc(ec2, v), "InvalidVpcID.NotFound"))
    _shaped(vpc_id, r"vpc-[0-9a-f]+", "VPC id")

    apex = ctx.unique_name("sim2real-typegrant-").lower().replace("_", "-") + ".example.net."
    zone = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "sim2real record type grant", "PrivateZone": True},
        VPC={"VPCRegion": ctx.region, "VPCId": vpc_id},
    )
    zone_id = zone["HostedZone"]["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda z=zone_id: _empty_then_delete(r53, z, apex), "NoSuchHostedZone"))
    _shaped(zone_id, r"Z[A-Z0-9]+", "hosted zone id")

    narrow, narrow_session, narrow_r53 = _granted_client(ctx, iam, sts, partition, zone_id, ["TXT"])
    _, _, wide_r53 = _granted_client(ctx, iam, sts, partition, zone_id, ["TXT", "A"])

    label, web = f"label.{apex}", f"web.{apex}"

    def txt(action, value):
        return {"Action": action, "ResourceRecordSet": {
            "Name": label, "Type": "TXT", "TTL": 120, "ResourceRecords": [{"Value": value}]}}

    a_create = {"Action": "CREATE", "ResourceRecordSet": {
        "Name": web, "Type": "A", "TTL": 120, "ResourceRecords": [{"Value": "192.0.2.44"}]}}
    mixed = {"Changes": [txt("UPSERT", '"second"'), a_create]}

    info = _after_grant(ctx, lambda: narrow_r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch={"Changes": [txt("CREATE", '"first"')]}
    ))["ChangeInfo"]
    _settle(ctx, r53, _change_id(info))
    first = {(label, "TXT"): ['"first"']}
    seen = _records(r53, zone_id, apex)
    assert seen == first, f"after the allowed TXT batch the zone holds {seen!r}"

    code, message = _refusal(
        lambda: narrow_r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch=mixed)
    )
    action = "route53:ChangeResourceRecordSets"
    head = (
        f"User: arn:{partition}:sts::{ctx.account}:assumed-role/{narrow}/{narrow_session} is not "
        f"authorized to perform: {action} on resource: arn:{partition}:route53:::hostedzone/"
        f"{zone_id} because no identity-based policy allows the {action} action"
    )
    tail = _DETAILS_TAIL.search(message or "")
    expected = head + (tail.group(0) if tail else "")
    assert (code, message) == ("AccessDenied", expected), (
        f"a batch adding an A record under a TXT-only grant gave {(code, message)!r}"
    )
    seen = _records(r53, zone_id, apex)
    assert seen == first, f"the denied batch changed the zone to {seen!r}"

    # The identical batch from a role whose condition also lists A is applied.
    info = _after_grant(ctx, lambda: wide_r53.change_resource_record_sets(
        HostedZoneId=zone_id, ChangeBatch=mixed
    ))["ChangeInfo"]
    _settle(ctx, r53, _change_id(info))
    seen = _records(r53, zone_id, apex)
    want = {(label, "TXT"): ['"second"'], (web, "A"): ["192.0.2.44"]}
    assert seen == want, f"after the TXT and A grant's batch the zone holds {seen!r}, expected {want!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
