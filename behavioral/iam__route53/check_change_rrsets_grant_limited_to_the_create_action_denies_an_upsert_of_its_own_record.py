"""change-rrsets-grant-limited-to-the-create-action-denies-an-upsert-of-its-own-record."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-rrsets-grant-limited-to-the-create-action-denies-an-upsert-of-its-own-record"
GROUP = "authorization"
SERVICES = ["iam", "route53"]

_POLICY_NAME = "record-action-scope"
_ACTIONS_KEY = "route53:ChangeResourceRecordSetsActions"
_TYPES_KEY = "route53:ChangeResourceRecordSetsRecordTypes"
_ZONE_ID = re.compile(r"Z[A-Z0-9]{1,31}")
_CHANGE_ID = re.compile(r"/change/C[A-Z0-9]{1,31}")

# A denial may end with a pointer to a per-request authorization id; only that id is read back.
_POINTER = re.compile(
    r"\. Go to https://[a-z0-9-]+\.console\.aws\.amazon\.com/iam/home\?region=[a-z0-9-]+"
    r"#/authorization-details/(\w+) for complete details, or call the "
    r"GetRequestAuthorizationDetails API with the following authorization id: \1\Z"
)


def _denial(head, message):
    """``head`` plus whichever authorization pointer ``message`` ends with, if any."""
    found = _POINTER.search(message or "")
    return head + (found.group(0) if found else "")


def _refusal(fn):
    """``(code, message)`` of the ClientError ``fn`` raises; a success fails the check."""
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _teardown(undo, *not_found):
    """A cleanup that runs ``undo()`` and raises on any error but the resource's not-found codes."""

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _cap(ctx, cap_s):
    """A wait bounded by the runner's remaining time."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 20.0))


def _once_allowed(ctx, fn, what):
    """Call ``fn`` until a fresh IAM grant takes effect: AccessDenied is retried, all else raises."""
    deadline = time.monotonic() + _cap(ctx, 120.0)
    delay = 2.0
    for _ in range(10):
        try:
            return fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied":
                raise
            if time.monotonic() > deadline:
                raise AssertionError(f"{what} was still AccessDenied at the deadline") from exc
        time.sleep(delay)
        delay = min(delay * 2, 20.0)
    raise AssertionError(f"{what} was still denied after the grant was given time to take effect")


def _txt_values(r53, zone_id, apex):
    """``{name: [values]}`` of every TXT record set in the zone below its apex."""
    out = {}
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rrset in page["ResourceRecordSets"]:
            if rrset["Type"] == "TXT" and rrset["Name"] != apex:
                out[rrset["Name"]] = sorted(r["Value"] for r in rrset["ResourceRecords"])
    return out


def _settled_txt(r53, zone_id, apex, want):
    """The zone's TXT records once they equal ``want``, or the last read after a bounded wait."""
    seen = {}
    for _ in range(10):
        seen = _txt_values(r53, zone_id, apex)
        if seen == want:
            return seen
        time.sleep(1.0)
    return seen


def _drop_zone(r53, zone_id, apex):
    """Remove the zone's own records, then the zone itself."""
    own = []
    for page in r53.get_paginator("list_resource_record_sets").paginate(HostedZoneId=zone_id):
        for rrset in page["ResourceRecordSets"]:
            if not (rrset["Name"] == apex and rrset["Type"] in ("NS", "SOA")):
                own.append({"Action": "DELETE", "ResourceRecordSet": rrset})
    if own:
        r53.change_resource_record_sets(HostedZoneId=zone_id, ChangeBatch={"Changes": own})
    r53.delete_hosted_zone(Id=zone_id)


def _zone(ctx, r53, label):
    """A public zone of the check's own under the reserved .test name space."""
    apex = ctx.unique_name(f"sim2real-xsvc-{label}").lower().replace("_", "-") + ".example.test."
    zone = r53.create_hosted_zone(
        Name=apex,
        CallerReference=str(uuid.uuid4()),
        HostedZoneConfig={"Comment": "sim2real-xsvc record action scope"},
    )["HostedZone"]
    zone_id = zone["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda z=zone_id, a=apex: _drop_zone(r53, z, a), "NoSuchHostedZone"))
    assert _ZONE_ID.fullmatch(zone_id), f"hosted zone id {zone_id!r} is not of the documented form"
    assert zone["Name"] == apex, f"zone name {zone['Name']!r} differs from the requested {apex!r}"
    return zone_id, apex


def _txt(action, name, value):
    return {"Action": action, "ResourceRecordSet": {
        "Name": name, "Type": "TXT", "TTL": 60, "ResourceRecords": [{"Value": value}],
    }}


def _statement(partition, zone_id, actions):
    """ChangeResourceRecordSets on one zone for TXT records and exactly ``actions``."""
    return {
        "Effect": "Allow",
        "Action": "route53:ChangeResourceRecordSets",
        "Resource": f"arn:{partition}:route53:::hostedzone/{zone_id}",
        "Condition": {"ForAllValues:StringEquals": {_ACTIONS_KEY: actions, _TYPES_KEY: ["TXT"]}},
    }


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A record change grant limited to CREATE leaves an UPSERT of the role's own record AccessDenied
    and the record as it was; adding UPSERT allows it, and DELETE stays denied under that grant.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/specifying-conditions-route53.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    r53 = ctx.client("route53")

    caller = sts.get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    assert caller.startswith(f"arn:{partition}:") and partition.startswith("aws"), (
        f"caller ARN {caller!r} names no AWS partition"
    )

    create_id, create_apex = _zone(ctx, r53, "rac")
    upsert_id, upsert_apex = _zone(ctx, r53, "rau")

    role = ctx.unique_name("sim2real-xsvc-ra")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    role_arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert role_arn == f"arn:{partition}:iam::{ctx.account}:role/{role}", (
        f"role ARN {role_arn!r} is not the role's documented form"
    )
    # Action values are upper case, as the condition key documents them.
    policy = {"Version": "2012-10-17", "Statement": [
        _statement(partition, create_id, ["CREATE"]),
        _statement(partition, upsert_id, ["CREATE", "UPSERT"]),
    ]}
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY_NAME, PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY_NAME), "NoSuchEntity"
    ))

    session = ctx.unique_name("ra")[:64]
    creds = _once_allowed(
        ctx, lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=session), "AssumeRole"
    )["Credentials"]
    session_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{session}"
    as_role = ctx.client("route53", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    names = {create_id: f"svc.{create_apex}", upsert_id: f"svc.{upsert_apex}"}
    apexes = {create_id: create_apex, upsert_id: upsert_apex}
    for zone_id in (create_id, upsert_id):
        info = _once_allowed(ctx, lambda z=zone_id: as_role.change_resource_record_sets(
            HostedZoneId=z, ChangeBatch={"Changes": [_txt("CREATE", names[z], '"first"')]},
        ), "a CREATE under a grant that lists CREATE")["ChangeInfo"]
        assert _CHANGE_ID.fullmatch(info["Id"]), f"change id {info['Id']!r} is not of the documented form"
        want = {names[zone_id]: ['"first"']}
        seen = _settled_txt(r53, zone_id, apexes[zone_id], want)
        assert seen == want, f"after the granted CREATE the zone's TXT records are {seen!r}"

    action = "route53:ChangeResourceRecordSets"

    def denied_head(zone_id):
        return (
            f"User: {session_arn} is not authorized to perform: {action} on resource: "
            f"arn:{partition}:route53:::hostedzone/{zone_id} "
            f"because no identity-based policy allows the {action} action"
        )

    code, message = _refusal(lambda: as_role.change_resource_record_sets(
        HostedZoneId=create_id,
        ChangeBatch={"Changes": [_txt("UPSERT", names[create_id], '"second"')]},
    ))
    assert (code, message) == ("AccessDenied", _denial(denied_head(create_id), message)), (
        f"an UPSERT under a CREATE-only grant gave {(code, message)!r}"
    )
    want = {names[create_id]: ['"first"']}
    seen = _settled_txt(r53, create_id, create_apex, want)
    assert seen == want, f"the denied UPSERT changed the zone's TXT records to {seen!r}"

    # The identical UPSERT under the grant that also lists UPSERT is allowed and applied.
    _once_allowed(ctx, lambda: as_role.change_resource_record_sets(
        HostedZoneId=upsert_id,
        ChangeBatch={"Changes": [_txt("UPSERT", names[upsert_id], '"second"')]},
    ), "an UPSERT under a grant that lists UPSERT")
    want = {names[upsert_id]: ['"second"']}
    seen = _settled_txt(r53, upsert_id, upsert_apex, want)
    assert seen == want, f"after the allowed UPSERT the zone's TXT records are {seen!r}"

    code, message = _refusal(lambda: as_role.change_resource_record_sets(
        HostedZoneId=upsert_id,
        ChangeBatch={"Changes": [_txt("DELETE", names[upsert_id], '"second"')]},
    ))
    assert (code, message) == ("AccessDenied", _denial(denied_head(upsert_id), message)), (
        f"a DELETE under a CREATE and UPSERT grant gave {(code, message)!r}"
    )
    seen = _settled_txt(r53, upsert_id, upsert_apex, want)
    assert seen == want, f"the denied DELETE changed the zone's TXT records to {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
