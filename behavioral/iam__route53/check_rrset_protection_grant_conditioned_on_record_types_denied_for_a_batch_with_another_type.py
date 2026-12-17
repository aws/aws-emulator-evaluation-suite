"""rrset-protection-grant-conditioned-on-record-types-denied-for-a-batch-with-another-type."""
from __future__ import annotations

import json
import re
import time
import uuid

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "rrset-protection-grant-conditioned-on-record-types-denied-for-a-batch-with-another-type"
GROUP = "authorization"
SERVICES = ["iam", "route53"]

_POLICY_NAME = "rrset-protection-scope"
_TYPE_KEY = "route53:ChangeResourceRecordSetsRecordTypes"
_ZONE_ID = re.compile(r"Z[A-Z0-9]{1,31}")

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


def _protections(r53, zone_id):
    """Every (name, type) protected in ``zone_id``, read page by page."""
    found, kwargs = set(), {"HostedZoneId": zone_id}
    while True:
        page = r53.list_resource_record_set_protections(**kwargs)
        found |= {(p["RecordName"], p["RecordType"]) for p in page["ResourceRecordSetProtections"]}
        if not page.get("NextToken"):
            return found
        kwargs["NextToken"] = page["NextToken"]


def _settled_protections(r53, zone_id, want):
    """The zone's protections once they equal ``want``, or the last read after a bounded wait."""
    held = set()
    for _ in range(10):
        held = _protections(r53, zone_id)
        if held == want:
            return held
        time.sleep(1.0)
    return held


def _drop_zone(r53, zone_id, apex):
    """Remove the zone's protections, then its own records, then the zone itself."""
    held = sorted(_protections(r53, zone_id))
    if held:
        r53.delete_resource_record_set_protections(
            HostedZoneId=zone_id,
            Protections=[{"RecordName": n, "RecordType": t} for n, t in held],
        )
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
        HostedZoneConfig={"Comment": "sim2real-xsvc record set protection scope"},
    )["HostedZone"]
    zone_id = zone["Id"].rsplit("/", 1)[-1]
    ctx.on_cleanup(_teardown(lambda z=zone_id, a=apex: _drop_zone(r53, z, a), "NoSuchHostedZone"))
    assert _ZONE_ID.fullmatch(zone_id), f"hosted zone id {zone_id!r} is not of the documented form"
    assert zone["Name"] == apex, f"zone name {zone['Name']!r} differs from the requested {apex!r}"
    return zone_id, apex


def _policy(partition, open_zone, keyed_zone):
    """Protection create on one zone without a condition, and on the other only for TXT."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": "route53:CreateResourceRecordSetProtections",
                "Resource": f"arn:{partition}:route53:::hostedzone/{open_zone}",
            },
            {
                "Effect": "Allow",
                "Action": "route53:CreateResourceRecordSetProtections",
                "Resource": f"arn:{partition}:route53:::hostedzone/{keyed_zone}",
                "Condition": {"ForAllValues:StringEquals": {_TYPE_KEY: ["TXT"]}},
            },
        ],
    })


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A protection grant conditioned on record types allows a TXT-only batch, but a batch that adds
    an MX protection is AccessDenied and creates nothing, while the zone granted without it is allowed.

    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/specifying-conditions-route53.html
    Reference: https://docs.aws.amazon.com/Route53/latest/DeveloperGuide/rrset-protection.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    r53 = ctx.client("route53")

    caller = sts.get_caller_identity()["Arn"]
    partition = caller.split(":")[1]
    assert caller.startswith(f"arn:{partition}:") and partition.startswith("aws"), (
        f"caller ARN {caller!r} names no AWS partition"
    )

    open_id, open_apex = _zone(ctx, r53, "rpo")
    keyed_id, keyed_apex = _zone(ctx, r53, "rpk")

    role = ctx.unique_name("sim2real-xsvc-rp")[:64]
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
    iam.put_role_policy(
        RoleName=role, PolicyName=_POLICY_NAME, PolicyDocument=_policy(partition, open_id, keyed_id)
    )
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName=_POLICY_NAME), "NoSuchEntity"
    ))

    session = ctx.unique_name("rp")[:64]
    creds = _once_allowed(
        ctx, lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=session), "AssumeRole"
    )["Credentials"]
    session_arn = f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{session}"
    as_role = ctx.client("route53", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    txt_name = f"txt.{keyed_apex}"
    _once_allowed(ctx, lambda: as_role.create_resource_record_set_protections(
        HostedZoneId=keyed_id, Protections=[{"RecordName": txt_name, "RecordType": "TXT"}],
    ), "a TXT-only protection batch under the type-conditioned grant")
    held = _settled_protections(r53, keyed_id, {(txt_name, "TXT")})
    assert held == {(txt_name, "TXT")}, (
        f"after the allowed TXT batch the conditioned zone holds {sorted(held)!r}"
    )

    mixed_name = f"mixed.{keyed_apex}"
    action = "route53:CreateResourceRecordSetProtections"
    keyed_arn = f"arn:{partition}:route53:::hostedzone/{keyed_id}"
    code, message = _refusal(lambda: as_role.create_resource_record_set_protections(
        HostedZoneId=keyed_id,
        Protections=[
            {"RecordName": mixed_name, "RecordType": "TXT"},
            {"RecordName": mixed_name, "RecordType": "MX"},
        ],
    ))
    head = (
        f"User: {session_arn} is not authorized to perform: {action} on resource: {keyed_arn} "
        f"because no identity-based policy allows the {action} action"
    )
    assert (code, message) == ("AccessDenied", _denial(head, message)), (
        f"a TXT plus MX batch under a TXT-only grant gave {(code, message)!r}"
    )
    held = _settled_protections(r53, keyed_id, {(txt_name, "TXT")})
    assert held == {(txt_name, "TXT")}, (
        f"the denied batch changed the conditioned zone's protections to {sorted(held)!r}"
    )

    # The identical batch on the zone granted without a condition is allowed.
    twin_name = f"mixed.{open_apex}"
    _once_allowed(ctx, lambda: as_role.create_resource_record_set_protections(
        HostedZoneId=open_id,
        Protections=[
            {"RecordName": twin_name, "RecordType": "TXT"},
            {"RecordName": twin_name, "RecordType": "MX"},
        ],
    ), "the TXT plus MX batch on the zone granted without a condition")
    want = {(twin_name, "TXT"), (twin_name, "MX")}
    held = _settled_protections(r53, open_id, want)
    assert held == want, f"after the allowed batch the unconditioned zone holds {sorted(held)!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
