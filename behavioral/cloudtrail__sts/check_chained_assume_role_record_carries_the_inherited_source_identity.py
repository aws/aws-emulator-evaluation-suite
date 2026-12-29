"""chained-assume-role-record-carries-the-inherited-source-identity."""
from __future__ import annotations

import datetime as dt
import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "chained-assume-role-record-carries-the-inherited-source-identity"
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


def _make_role(ctx, iam, name: str, trust: dict, allow: list[str]) -> str:
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps(trust),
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


def _as_session(ctx, svc: str, granted: dict):
    c = granted["Credentials"]
    return ctx.client(svc, region=ctx.region, creds={
        "aws_access_key_id": c["AccessKeyId"],
        "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"],
    })


def _records_for(ct, role_arn: str, since: dt.datetime) -> list[dict]:
    """Every AssumeRole record naming ``role_arn`` as its resource, all pages."""
    kw = {
        "LookupAttributes": [{"AttributeKey": "ResourceName", "AttributeValue": role_arn}],
        "StartTime": since,
    }
    found: list[dict] = []
    while True:
        page = ct.lookup_events(**kw)
        found += [json.loads(e["CloudTrailEvent"]) for e in page["Events"]
                  if e.get("EventName") == "AssumeRole"]
        if not page.get("NextToken"):
            return found
        kw["NextToken"] = page["NextToken"]


def _await_sessions(ctx, ct, role_arn: str, since: dt.datetime, sessions: set[str]) -> dict:
    """Poll event history until an AssumeRole record exists for every session name in ``sessions``."""
    left = ctx.time_left()
    budget = _TRAIL_BUDGET_S if left is None else max(5.0, min(_TRAIL_BUDGET_S, left - 60))
    deadline = time.monotonic() + budget
    while True:
        by_session = {}
        for rec in _records_for(ct, role_arn, since):
            name = (rec.get("requestParameters") or {}).get("roleSessionName")
            if name in sessions:
                by_session[name] = rec
        if set(by_session) == sessions:
            return by_session
        if time.monotonic() > deadline:
            raise AssertionError(
                f"after {budget:.0f}s event history held AssumeRole records for "
                f"{sorted(by_session)!r} of the sessions {sorted(sessions)!r}"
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
    """A chained AssumeRole that sends no SourceIdentity is answered and audited with the one its
    calling session was given, while a chain from a session without one records none.

    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html
    Reference: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_monitor.html
    """
    iam = ctx.client("iam")
    sts = ctx.client("sts", region=ctx.region)
    ct = ctx.client("cloudtrail", region=ctx.region)
    since = dt.datetime.now(dt.timezone.utc) - dt.timedelta(minutes=2)
    partition = sts.get_caller_identity()["Arn"].split(":")[1]

    tail = ctx.unique_name("").replace("-", "")[-10:]
    identity = f"auditor.{tail}"

    entry_name = ctx.unique_name("sim2real-xsvc-si-entry-")
    entry_arn = _make_role(ctx, iam, entry_name, {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": ["sts:AssumeRole", "sts:SetSourceIdentity"],
        }],
    }, ["sts:AssumeRole", "sts:SetSourceIdentity"])

    next_name = ctx.unique_name("sim2real-xsvc-si-next-")
    next_arn = _make_role(ctx, iam, next_name, {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"},
            "Action": ["sts:AssumeRole", "sts:SetSourceIdentity"],
            "Condition": {"ArnEquals": {"aws:PrincipalArn": entry_arn}},
        }],
    }, ["sts:GetCallerIdentity"])

    marked = _assume(sts, RoleArn=entry_arn, RoleSessionName=f"marked{tail}",
                     SourceIdentity=identity)
    assert marked.get("SourceIdentity") == identity, (
        f"AssumeRole with SourceIdentity {identity!r} answered {marked.get('SourceIdentity')!r}"
    )
    plain = _assume(sts, RoleArn=entry_arn, RoleSessionName=f"plain{tail}")
    assert "SourceIdentity" not in plain, (
        f"AssumeRole without SourceIdentity answered one: {plain.get('SourceIdentity')!r}"
    )

    chained_session = f"chained{tail}"
    control_session = f"control{tail}"
    chained = _assume(_as_session(ctx, "sts", marked), RoleArn=next_arn,
                      RoleSessionName=chained_session)
    control = _assume(_as_session(ctx, "sts", plain), RoleArn=next_arn,
                      RoleSessionName=control_session)
    assert chained.get("SourceIdentity") == identity, (
        "the chained AssumeRole sent no SourceIdentity and should answer the calling session's "
        f"{identity!r}; it answered {chained.get('SourceIdentity')!r}"
    )
    assert "SourceIdentity" not in control, (
        f"the control chain answered SourceIdentity {control.get('SourceIdentity')!r}"
    )

    records = _await_sessions(ctx, ct, next_arn, since, {chained_session, control_session})

    rec = records[chained_session]
    params = rec.get("requestParameters") or {}
    answer = rec.get("responseElements") or {}
    caller = rec.get("userIdentity") or {}
    assert rec.get("errorCode") is None, f"the chained AssumeRole recorded {rec.get('errorCode')!r}"
    assert params.get("roleArn") == next_arn, (
        f"the chained record names roleArn of length {len(params.get('roleArn') or '')}, "
        "not the second role"
    )
    assert answer.get("sourceIdentity") == identity, (
        f"the chained record's responseElements.sourceIdentity is {answer.get('sourceIdentity')!r}, "
        f"expected {identity!r}; responseElements keys {sorted(answer)!r}"
    )
    assert params.get("sourceIdentity") is None, (
        "the chained request sent no SourceIdentity, yet its requestParameters list "
        f"{params.get('sourceIdentity')!r}; keys {sorted(params)!r}"
    )
    assert caller.get("arn") == marked["AssumedRoleUser"]["Arn"], (
        "the chained record should name the first role's marked session as its caller; "
        f"userIdentity.arn has length {len(caller.get('arn') or '')}"
    )
    assert (caller.get("sessionContext") or {}).get("sourceIdentity") == identity, (
        "the chained record's caller session context should carry the source identity: got "
        f"{(caller.get('sessionContext') or {}).get('sourceIdentity')!r}"
    )

    twin = records[control_session]
    twin_params = twin.get("requestParameters") or {}
    twin_answer = twin.get("responseElements") or {}
    assert twin.get("errorCode") is None, f"the control AssumeRole recorded {twin.get('errorCode')!r}"
    assert "sourceIdentity" not in twin_params, (
        f"the control chain's requestParameters carry sourceIdentity "
        f"{twin_params.get('sourceIdentity')!r}"
    )
    assert "sourceIdentity" not in twin_answer, (
        f"the control chain's responseElements carry sourceIdentity "
        f"{twin_answer.get('sourceIdentity')!r}"
    )
    assert (twin.get("userIdentity") or {}).get("arn") == plain["AssumedRoleUser"]["Arn"], (
        "the control record should name the plain session as its caller"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
