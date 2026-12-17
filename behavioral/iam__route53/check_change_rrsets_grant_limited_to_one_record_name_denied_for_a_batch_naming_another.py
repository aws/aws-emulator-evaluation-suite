"""change-rrsets-grant-limited-to-one-record-name-denied-for-a-batch-naming-another."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "change-rrsets-grant-limited-to-one-record-name-denied-for-a-batch-naming-another"
GROUP = "authorization"
SERVICES = ["iam", "route53"]

_POLICY_NAME = "record-name-scope"
_NAMES_KEY = "route53:ChangeResourceRecordSetsNormalizedRecordNames"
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
        HostedZoneConfig={"Comment": "sim2real-xsvc record name scope"},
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


def _statement(partition, zone_id, names):
    """ChangeResourceRecordSets on one zone for TXT records with exactly ``names``."""
    return {
        "Effect": "Allow",
        "Action": "route53:ChangeResourceRecordSets",
        "Resource": f"arn:{partition}:route53:::hostedzone/{zone_id}",
        "Condition": {"ForAllValues:StringEquals": {_NAMES_KEY: names, _TYPES_KEY: ["TXT"]}},
    }


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A record change grant limited to one normalized name matches that name in any case, but a
    batch that also names another record is AccessDenied whole, while a grant naming both allows it.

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

    narrow_id, narrow_apex = _zone(ctx, r53, "rnn")
    wide_id, wide_apex = _zone(ctx, r53, "rnw")
    narrow_app, narrow_other = f"app.{narrow_apex}", f"other.{narrow_apex}"
    wide_app, wide_other = f"app.{wide_apex}", f"other.{wide_apex}"

    role = ctx.unique_name("sim2real-xsvc-rn")[:64]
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
    # Condition values are the normalized form: lower case, no trailing dot.
    policy = {"Version": "2012-10-17", "Statement": [
        _statement(partition, narrow_id, [narrow_app.rstrip(".")]),
        _statement(partition, wide_id, [wide_app.rstrip("."), wide_other.rstrip(".")]),
    ]}
    iam.put_role_policy(RoleName=role, PolicyName=_POLICY_NAME, PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY_NAME), "NoSuchEntity"
    ))

    session = ctx.unique_name("rn")[:64]
    creds = _once_allowed(
        ctx, lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=session), "AssumeRole"
    )["Credentials"]
    session_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{session}"
    as_role = ctx.client("route53", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    for zone_id, app, apex in ((narrow_id, narrow_app, narrow_apex), (wide_id, wide_app, wide_apex)):
        info = _once_allowed(ctx, lambda z=zone_id, a=app: as_role.change_resource_record_sets(
            HostedZoneId=z, ChangeBatch={"Changes": [_txt("CREATE", a.upper(), '"first"')]},
        ), "an upper-case CREATE of the one granted name")["ChangeInfo"]
        assert _CHANGE_ID.fullmatch(info["Id"]), f"change id {info['Id']!r} is not of the documented form"
        seen = _settled_txt(r53, zone_id, apex, {app: ['"first"']})
        assert seen == {app: ['"first"']}, f"after the granted CREATE the zone's TXT records are {seen!r}"

    action = "route53:ChangeResourceRecordSets"
    narrow_arn = f"arn:{partition}:route53:::hostedzone/{narrow_id}"
    code, message = _refusal(lambda: as_role.change_resource_record_sets(
        HostedZoneId=narrow_id,
        ChangeBatch={"Changes": [
            _txt("UPSERT", narrow_app, '"second"'),
            _txt("CREATE", narrow_other, '"second"'),
        ]},
    ))
    head = (
        f"User: {session_arn} is not authorized to perform: {action} on resource: {narrow_arn} "
        f"because no identity-based policy allows the {action} action"
    )
    assert (code, message) == ("AccessDenied", _denial(head, message)), (
        f"a batch naming a record outside the granted name gave {(code, message)!r}"
    )
    seen = _settled_txt(r53, narrow_id, narrow_apex, {narrow_app: ['"first"']})
    assert seen == {narrow_app: ['"first"']}, (
        f"the denied batch changed the zone's TXT records to {seen!r}"
    )

    # The identical batch under a grant naming both records is allowed and applied whole.
    _once_allowed(ctx, lambda: as_role.change_resource_record_sets(
        HostedZoneId=wide_id,
        ChangeBatch={"Changes": [
            _txt("UPSERT", wide_app, '"second"'),
            _txt("CREATE", wide_other, '"second"'),
        ]},
    ), "the two-name batch under the grant naming both")
    want = {wide_app: ['"second"'], wide_other: ['"second"']}
    seen = _settled_txt(r53, wide_id, wide_apex, want)
    assert seen == want, f"after the allowed batch the zone's TXT records are {seen!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
