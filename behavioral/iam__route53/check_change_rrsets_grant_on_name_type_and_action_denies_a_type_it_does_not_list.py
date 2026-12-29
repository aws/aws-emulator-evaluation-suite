"""change-rrsets-grant-on-name-type-and-action-denies-a-type-it-does-not-list."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-rrsets-grant-on-name-type-and-action-denies-a-type-it-does-not-list"
GROUP = "authorization"
SERVICES = ["iam", "route53"]

_ACTION = "route53:ChangeResourceRecordSets"
_INLINE = "dns-record-scope"
_HOSTED_ZONE_ID = re.compile(r"Z[A-Z0-9]{1,31}")
_CHANGE = re.compile(r"/change/C[A-Z0-9]{1,31}")
# Some denials append a link to the request's authorization details; it carries a per-request id.
_DETAILS_TAIL = re.compile(
    r"\. Go to https://[a-z0-9-]+\.console\.aws\.amazon\.com/iam/home\?region=[a-z0-9-]+"
    r"#/authorization-details/(?P<auth>\w+) for complete details, or call the "
    r"GetRequestAuthorizationDetails API with the following authorization id: (?P=auth)$"
)
_GRANT_WAIT_S = 120.0
_SETTLE_WAIT_S = 60.0


def _teardown(undo, *not_found):
    """Run ``undo()``; only the resource's own not-found codes count as already gone."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(fn):
    """The ``(code, message)`` ``fn()`` is refused with; an accepted call fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"].get("Code"), exc.response["Error"].get("Message")
    raise AssertionError(f"the request was expected to be refused but was accepted: {answer!r}")


def _bounded(ctx, want_s):
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return max(5.0, min(want_s, left - 30.0))


def _after_grant(ctx, fn, label):
    """``fn()`` once an IAM change has reached Route 53; only AccessDenied is waited through."""
    deadline = time.monotonic() + _bounded(ctx, _GRANT_WAIT_S)
    pause = 2.0
    for _ in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
        time.sleep(pause)
        pause = min(pause * 2, 16.0)
    raise AssertionError(f"{label} stayed AccessDenied after ten attempts")


def _records(r53, zone_id, apex):
    """``{(name, type): sorted values}`` for every record set except the apex NS and SOA."""
    found = {}
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rrset in page["ResourceRecordSets"]:
            if rrset["Name"] == apex and rrset["Type"] in ("NS", "SOA"):
                continue
            found[(rrset["Name"], rrset["Type"])] = sorted(
                v["Value"] for v in rrset.get("ResourceRecords", [])
            )
    return found


def _until_records(ctx, r53, zone_id, apex, want):
    """Poll the zone's record sets until they equal ``want``; raise with the last read if not."""
    deadline = time.monotonic() + _bounded(ctx, _SETTLE_WAIT_S)
    while True:
        seen = _records(r53, zone_id, apex)
        if seen == want:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"zone record sets are {seen!r}, expected {want!r}")
        time.sleep(2.0)


def _empty_and_delete(r53, zone_id, apex):
    """Delete every record set the check added, then the hosted zone."""
    extra = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        extra += [
            {"Action": "DELETE", "ResourceRecordSet": rrset}
            for rrset in page["ResourceRecordSets"]
            if not (rrset["Name"] == apex and rrset["Type"] in ("NS", "SOA"))
        ]
    if extra:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": extra})
    r53.delete_hosted_zone(Id=zone_id)


def _change(action, name, rtype, value):
    return {"Action": action, "ResourceRecordSet": {
        "Name": name, "Type": rtype, "TTL": 300, "ResourceRecords": [{"Value": value}],
    }}


def _scope(zone_arn, name, types):
    """A statement scoping record changes in one zone by normalized name, record type and action."""
    return {
        "Effect": "Allow",
        "Action": _ACTION,
        "Resource": zone_arn,
        "Condition": {"ForAllValues:StringEquals": {
            "route53:ChangeResourceRecordSetsNormalizedRecordNames": [name],
            "route53:ChangeResourceRecordSetsRecordTypes": types,
            "route53:ChangeResourceRecordSetsActions": ["CREATE", "UPSERT"],
        }},
    }


def _own_zone(ctx, r53, label):
    """A public hosted zone of the check's own, tagged, with its teardown registered."""
    apex = ctx.unique_name(f"sim2real-xsvc-{label}-").lower() + ".example.org."
    hosted = r53.create_hosted_zone(
        Name=apex, CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "sim2real-xsvc name type action grant"},
    )["HostedZone"]
    zone_id = hosted["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda z=zone_id, a=apex: _empty_and_delete(r53, z, a),
                             "NoSuchHostedZone"))
    assert _HOSTED_ZONE_ID.fullmatch(zone_id), f"hosted zone id {zone_id!r} has no documented form"
    r53.change_tags_for_resource(ResourceType="hostedzone", ResourceId=zone_id,
                                 AddTags=[{"Key": "sim2real", "Value": CHECK}])
    return zone_id, apex


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A grant combining record name, record type and action keys allows MX CREATE and UPSERT at the
    name but refuses a TXT record there as AccessDenied, leaving the zone as it was, while the same
    batch is applied in a zone whose grant also lists TXT.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/specifying-conditions-route53.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    r53 = ctx.client("route53")

    me = sts.get_caller_identity()["Arn"]
    partition = me.split(":")[1]
    assert me.startswith(f"arn:{partition}:") and partition.startswith("aws"), (
        f"caller ARN {me!r} carries no AWS partition"
    )

    mx_id, mx_apex = _own_zone(ctx, r53, "r53ntm")
    both_id, both_apex = _own_zone(ctx, r53, "r53ntb")
    mx_arn = f"arn:{partition}:route53:::hostedzone/{mx_id}"
    both_arn = f"arn:{partition}:route53:::hostedzone/{both_id}"
    mx_mail, both_mail = f"mail.{mx_apex}", f"mail.{both_apex}"

    role_name = ctx.unique_name("sim2real-xsvc-r53nta")[:64]
    trust = json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole",
    }]})
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=trust,
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    assert role_arn == f"arn:{partition}:iam::{ctx.account}:role/{role_name}", (
        f"role ARN {role_arn!r} is not the documented form for the role"
    )
    # Condition values are normalized: lower case, no trailing dot.
    policy = json.dumps({"Version": "2012-10-17", "Statement": [
        _scope(mx_arn, mx_mail.rstrip("."), ["MX"]),
        _scope(both_arn, both_mail.rstrip("."), ["MX", "TXT"]),
    ]})
    iam.put_role_policy(RoleName=role_name, PolicyName=_INLINE, PolicyDocument=policy)
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role_name, PolicyName=_INLINE), "NoSuchEntity"
    ))

    session_name = ctx.unique_name("nta")[:64]
    creds = _after_grant(
        ctx, lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=session_name),
        "AssumeRole of the new role",
    )["Credentials"]
    scoped = ctx.client("route53", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    # Positive controls in both zones: the granted name, type and both granted actions.
    for zone_id, apex, mail in ((mx_id, mx_apex, mx_mail), (both_id, both_apex, both_mail)):
        created = _after_grant(ctx, lambda z=zone_id, m=mail: scoped.change_resource_record_sets(
            HostedZoneId=z,
            ChangeBatch={"Changes": [_change("CREATE", m, "MX", "10 a.example.org.")]},
        ), "the granted MX CREATE")["ChangeInfo"]
        assert _CHANGE.fullmatch(created["Id"]), (
            f"change id {created['Id']!r} has no documented form"
        )
        scoped.change_resource_record_sets(
            HostedZoneId=zone_id,
            ChangeBatch={"Changes": [_change("UPSERT", mail, "MX", "20 b.example.org.")]},
        )
        _until_records(ctx, r53, zone_id, apex, {(mail, "MX"): ["20 b.example.org."]})

    # The one break: the granted name and action, but a record type the grant does not list.
    got = _refused(lambda: scoped.change_resource_record_sets(
        HostedZoneId=mx_id,
        ChangeBatch={"Changes": [_change("CREATE", mx_mail, "TXT", '"scoped"')]},
    ))
    session_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role_name}/{session_name}"
    expected = (
        f"User: {session_arn} is not authorized to perform: {_ACTION} on resource: {mx_arn} "
        f"because no identity-based policy allows the {_ACTION} action"
    )
    tail = _DETAILS_TAIL.search(got[1] or "")
    if tail:
        expected += tail.group(0)
    assert got == ("AccessDenied", expected), f"a TXT CREATE at the granted name gave {got!r}"
    _until_records(ctx, r53, mx_id, mx_apex, {(mx_mail, "MX"): ["20 b.example.org."]})

    # Twin: the identical TXT CREATE where the grant also lists TXT is applied.
    scoped.change_resource_record_sets(
        HostedZoneId=both_id,
        ChangeBatch={"Changes": [_change("CREATE", both_mail, "TXT", '"scoped"')]},
    )
    _until_records(ctx, r53, both_id, both_apex, {
        (both_mail, "MX"): ["20 b.example.org."], (both_mail, "TXT"): ['"scoped"'],
    })


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
