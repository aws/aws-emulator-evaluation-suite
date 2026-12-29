"""chained-assume-role-record-lists-the-incoming-transitive-tags."""
from __future__ import annotations

import datetime as dt
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "chained-assume-role-record-lists-the-incoming-transitive-tags"
GROUP = "audit-trail"
SERVICES = ["cloudtrail", "sts"]

# Management events reach event history minutes after the call; this bounds the whole search.
_TRAIL_BUDGET_S = 900


def _drop_role(iam, name: str) -> None:
    """Delete the role's inline policies, then the role; an absent role is already gone."""
    try:
        for policy in iam.list_role_policies(RoleName=name)["PolicyNames"]:
            iam.delete_role_policy(RoleName=name, PolicyName=policy)
        iam.delete_role(RoleName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


def _make_role(ctx, iam, name: str, trust_statement: dict, allow: list[str]) -> str:
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(
            {"Version": "2012-10-17", "Statement": [trust_statement]}),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda n=name: _drop_role(iam, n))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of length {len(arn)} that does not name role {name!r}"
    )
    iam.put_role_policy(
        RoleName=name,
        PolicyName="chain-permissions",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": allow, "Resource": "*"}],
        }),
    )
    return arn


def _assume(sts, **kw) -> dict:
    """AssumeRole, waiting out a trust policy or role permission that has not reached STS yet."""
    pause = 2.0
    for attempt in range(10):
        try:
            return sts.assume_role(**kw)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(pause)
        pause = min(pause * 1.6, 15.0)
    raise AssertionError("unreachable")


def _session_sts(ctx, granted: dict):
    c = granted["Credentials"]
    return ctx.client("sts", region=ctx.region, creds={
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"],
    })


def _assume_role_records(ct, role_arn: str, since: dt.datetime) -> list[dict]:
    """The AssumeRole records whose resource is ``role_arn``, every page."""
    kw = {
        "LookupAttributes": [{"AttributeKey": "ResourceName", "AttributeValue": role_arn}],
        "StartTime": since,
    }
    out: list[dict] = []
    while True:
        page = ct.lookup_events(**kw)
        out += [json.loads(e["CloudTrailEvent"]) for e in page["Events"]
                if e.get("EventName") == "AssumeRole"]
        token = page.get("NextToken")
        if not token:
            return out
        kw["NextToken"] = token


def _records_by_session(ctx, ct, role_arn, since, wanted: set[str]) -> dict:
    """Poll event history until each session name in ``wanted`` has its AssumeRole record."""
    left = ctx.time_left()
    budget = _TRAIL_BUDGET_S if left is None else max(5.0, min(_TRAIL_BUDGET_S, left - 60))
    deadline = time.monotonic() + budget
    while True:
        seen = {}
        for rec in _assume_role_records(ct, role_arn, since):
            session = (rec.get("requestParameters") or {}).get("roleSessionName")
            if session in wanted:
                seen[session] = rec
        if set(seen) == wanted:
            return seen
        if time.monotonic() > deadline:
            raise AssertionError(
                f"event history held records for {sorted(seen)!r} of {sorted(wanted)!r} "
                f"after {budget:.0f}s"
            )
        time.sleep(2)


@tags(
    "axis:happy-path",
    "cap:c7",
    "concern:eventing",
    "concern:representation",
    "plane:control",
)
def run(ctx) -> None:
    """A session tag marked transitive on the first AssumeRole appears as incomingTransitiveTags in
    the record of the chained AssumeRole, while a non-transitive tag and an untagged chain add none.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_session-tags.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts", region=ctx.region)
    ct = ctx.client("cloudtrail", region=ctx.region)
    since = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=2)
    partition = sts.get_caller_identity()["Arn"].split(":")[1]
    root = f"arn:{partition}:iam::{ctx.account}:root"

    tail = ctx.unique_name("").replace("-", "")[-10:]
    carried = f"team-{tail}"
    dropped = f"stage-{tail}"
    own = f"ticket-{tail}"

    first_name = ctx.unique_name("sim2real-xsvc-tt-first-")
    first_arn = _make_role(ctx, iam, first_name, {
        "Effect": "Allow", "Principal": {"AWS": root},
        "Action": ["sts:AssumeRole", "sts:TagSession"],
    }, ["sts:AssumeRole", "sts:TagSession"])
    second_name = ctx.unique_name("sim2real-xsvc-tt-second-")
    second_arn = _make_role(ctx, iam, second_name, {
        "Effect": "Allow", "Principal": {"AWS": root},
        "Action": ["sts:AssumeRole", "sts:TagSession"],
        "Condition": {"ArnEquals": {"aws:PrincipalArn": first_arn}},
    }, ["sts:GetCallerIdentity"])

    session_tags = [{"Key": "Team", "Value": carried}, {"Key": "Stage", "Value": dropped}]
    passing = _assume(sts, RoleArn=first_arn, RoleSessionName=f"passing{tail}",
                      Tags=session_tags, TransitiveTagKeys=["Team"])
    keeping = _assume(sts, RoleArn=first_arn, RoleSessionName=f"keeping{tail}",
                      Tags=session_tags)

    chained_session = f"chained{tail}"
    control_session = f"control{tail}"
    _assume(_session_sts(ctx, passing), RoleArn=second_arn, RoleSessionName=chained_session,
            Tags=[{"Key": "Ticket", "Value": own}])
    _assume(_session_sts(ctx, keeping), RoleArn=second_arn, RoleSessionName=control_session,
            Tags=[{"Key": "Ticket", "Value": own}])

    records = _records_by_session(ctx, ct, second_arn, since, {chained_session, control_session})

    chained = records[chained_session]
    params = chained.get("requestParameters") or {}
    assert chained.get("errorCode") is None, (
        f"the chained AssumeRole recorded error {chained.get('errorCode')!r}"
    )
    assert params.get("roleArn") == second_arn, (
        "the chained record's roleArn does not name the second role "
        f"(length {len(params.get('roleArn') or '')})"
    )
    assert params.get("incomingTransitiveTags") == {"Team": carried}, (
        "the chained record should list exactly the tag marked transitive upstream: expected "
        f"{ {'Team': carried}!r}, got {params.get('incomingTransitiveTags')!r}"
    )
    sent = sorted((t.get("key"), t.get("value")) for t in params.get("tags") or [])
    assert sent == [("Ticket", own)], (
        f"the chained record's tags should be the one tag that request sent; got {sent!r}"
    )
    assert "transitiveTagKeys" not in params, (
        f"the chained request marked no keys transitive, yet its record lists "
        f"{params.get('transitiveTagKeys')!r}"
    )
    assert (chained.get("userIdentity") or {}).get("arn") == passing["AssumedRoleUser"]["Arn"], (
        "the chained record should name the session that passed the transitive tag as its caller"
    )

    control = records[control_session]
    control_params = control.get("requestParameters") or {}
    assert control.get("errorCode") is None, (
        f"the control AssumeRole recorded error {control.get('errorCode')!r}"
    )
    assert "incomingTransitiveTags" not in control_params, (
        "a chain from a session whose tags were not transitive inherited "
        f"{control_params.get('incomingTransitiveTags')!r}"
    )
    control_sent = sorted((t.get("key"), t.get("value")) for t in control_params.get("tags") or [])
    assert control_sent == [("Ticket", own)], (
        f"the control record's tags should be the one tag it sent; got {control_sent!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
