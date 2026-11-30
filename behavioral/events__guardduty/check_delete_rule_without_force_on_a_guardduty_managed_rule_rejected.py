"""delete-rule-without-force-on-a-guardduty-managed-rule-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "delete-rule-without-force-on-a-guardduty-managed-rule-rejected"
GROUP = "eventing"
SERVICES = ["events", "guardduty"]

_RULE_PREFIX = "DO-NOT-DELETE-AmazonGuardDutyMalwareProtectionS3"
_PLAN_PRINCIPAL = "malware-protection-plan.guardduty.amazonaws.com"
_ACTIVE_BUDGET_S = 300.0
_RULE_BUDGET_S = 180.0
_MANAGED_REFUSAL = "{name} is a managed rule. Set 'force' parameter to true to override."


def _wait_budget(ctx, ceiling_s: float) -> float:
    """A wait bound that never exceeds the time the runner still allows, with a floor."""
    left = ctx.time_left()
    if left is None:
        return ceiling_s
    return max(5.0, min(ceiling_s, left - 30.0))


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _make_bucket(ctx, s3) -> str:
    name = ctx.unique_name("sim2real-xsvc-mpbkt-")[:63]
    if ctx.region == "us-east-1":
        s3.create_bucket(Bucket=name)
    else:
        s3.create_bucket(Bucket=name, CreateBucketConfiguration={"LocationConstraint": ctx.region})
    ctx.on_cleanup(lambda: _drain_and_remove_bucket(s3, name))
    s3.put_bucket_tagging(Bucket=name, Tagging={"TagSet": [{"Key": "sim2real", "Value": CHECK}]})
    return name


def _drain_and_remove_bucket(s3, name: str) -> None:
    try:
        pages = list(s3.get_paginator("list_objects_v2").paginate(Bucket=name))
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchBucket":
            return
        raise
    for page in pages:
        keys = [{"Key": obj["Key"]} for obj in page.get("Contents", [])]
        if keys:
            errors = s3.delete_objects(Bucket=name, Delete={"Objects": keys}).get("Errors")
            if errors:
                raise RuntimeError(f"objects left in the bucket: {errors[:3]!r}")
    _teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket")()


def _scan_role(ctx, iam, bucket: str) -> str:
    """A role the plan assumes, scoped to its managed rule and this bucket."""
    role = ctx.unique_name("sim2real-xsvc-mprole-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": _PLAN_PRINCIPAL},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=role,
        AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    rule_arn = f"arn:aws:events:{ctx.region}:{ctx.account}:rule/{_RULE_PREFIX}*"
    doc = {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": ["events:PutRule", "events:DeleteRule", "events:PutTargets",
                           "events:RemoveTargets"],
                "Resource": [rule_arn],
                "Condition": {"StringLike": {"events:ManagedBy": _PLAN_PRINCIPAL}},
            },
            {
                "Effect": "Allow",
                "Action": ["events:DescribeRule", "events:ListTargetsByRule"],
                "Resource": [rule_arn],
            },
            {
                "Effect": "Allow",
                "Action": ["s3:PutBucketNotification", "s3:GetBucketNotification", "s3:ListBucket"],
                "Resource": [f"arn:aws:s3:::{bucket}"],
            },
            {
                "Effect": "Allow",
                "Action": ["s3:GetObject", "s3:GetObjectVersion", "s3:PutObjectTagging",
                           "s3:GetObjectTagging", "s3:PutObjectVersionTagging",
                           "s3:GetObjectVersionTagging"],
                "Resource": [f"arn:aws:s3:::{bucket}/*"],
            },
            {
                "Effect": "Allow",
                "Action": ["s3:PutObject"],
                "Resource": [f"arn:aws:s3:::{bucket}/malware-protection-resource-validation-object"],
            },
        ],
    }
    iam.put_role_policy(RoleName=role, PolicyName="scan-access", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="scan-access"), "NoSuchEntity"))
    return arn


def _open_plan(gd, role_arn: str, bucket: str) -> str:
    """CreateMalwareProtectionPlan, retried while the new role's grant propagates."""
    delay = 2.0
    for attempt in range(8):
        try:
            return gd.create_malware_protection_plan(
                Role=role_arn,
                ProtectedResource={"S3Bucket": {"BucketName": bucket}},
                Tags={"sim2real": CHECK},
            )["MalwareProtectionPlanId"]
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("AccessDeniedException", "BadRequestException") or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


def _plan_settled(ctx, gd, plan_id: str) -> dict:
    deadline = time.monotonic() + _wait_budget(ctx, _ACTIVE_BUDGET_S)
    while True:
        plan = gd.get_malware_protection_plan(MalwareProtectionPlanId=plan_id)
        if plan["Status"] in ("ACTIVE", "WARNING", "ERROR"):
            return plan
        if time.monotonic() > deadline:
            raise AssertionError(f"plan stayed {plan['Status']!r} past its wait")
        time.sleep(2)




def _object_created_branches(pattern: dict) -> list:
    """The pattern's Object Created branches, whether top level or under "$or"."""
    branches = pattern.get("$or", [pattern])
    return [b for b in branches if b.get("detail-type") == ["Object Created"]]


def _pattern_buckets(rule: dict) -> list:
    pattern = json.loads(rule.get("EventPattern") or "{}")
    names = []
    for branch in _object_created_branches(pattern):
        names.extend(branch.get("detail", {}).get("bucket", {}).get("name", []))
    return names


def _rules_naming(events, bucket: str) -> list:
    found = []
    for page in events.get_paginator("list_rules").paginate(NamePrefix=_RULE_PREFIX):
        found.extend(r for r in page["Rules"] if bucket in _pattern_buckets(r))
    return found


def _poll_rules(ctx, events, bucket: str, *, want_present: bool) -> list:
    deadline = time.monotonic() + _wait_budget(ctx, _RULE_BUDGET_S)
    while True:
        rules = _rules_naming(events, bucket)
        if bool(rules) == want_present:
            return rules
        if time.monotonic() > deadline:
            seen = [(r["Name"], r.get("EventPattern")) for r in
                    events.list_rules(NamePrefix=_RULE_PREFIX)["Rules"]]
            raise AssertionError(
                f"managed rules naming the bucket present={bool(rules)}, wanted {want_present}; "
                f"prefix listing: {seen!r}")
        time.sleep(2)


def _retire_plan(ctx, gd, events, plan_id: str, bucket: str) -> None:
    """Delete the plan and wait until its managed rule is gone, so the role outlives it."""
    try:
        gd.delete_malware_protection_plan(MalwareProtectionPlanId=plan_id)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ResourceNotFoundException":
            raise
    _poll_rules(ctx, events, bucket, want_present=False)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:eventing", "plane:control")
def run(ctx) -> None:
    """DeleteRule without Force is refused on the rule GuardDuty manages for a protected bucket,
    which keeps its pattern and targets, while the same call deletes a customer's own rule.
    """

    s3 = ctx.client("s3")
    iam = ctx.client("iam")
    gd = ctx.client("guardduty")
    events = ctx.client("events")

    own = ctx.unique_name("sim2real-xsvc-mpown-")[:64]
    events.put_rule(Name=own, EventPattern=json.dumps({"source": ["com.example.orders"]}), State="ENABLED",
                    Tags=[{"Key": "sim2real", "Value": CHECK}])
    ctx.on_cleanup(_teardown(lambda: events.delete_rule(Name=own), "ResourceNotFoundException"))

    bucket = _make_bucket(ctx, s3)
    role_arn = _scan_role(ctx, iam, bucket)
    plan_id = _open_plan(gd, role_arn, bucket)
    ctx.on_cleanup(lambda: _retire_plan(ctx, gd, events, plan_id, bucket))
    plan = _plan_settled(ctx, gd, plan_id)
    assert plan["Status"] == "ACTIVE", f"plan settled as {plan['Status']!r}: {plan.get('StatusReasons')!r}"

    rules = _poll_rules(ctx, events, bucket, want_present=True)
    assert len(rules) == 1, f"{len(rules)} managed rules name the bucket"
    name = rules[0]["Name"]
    before = events.describe_rule(Name=name)
    targets_before = sorted(t["Id"] for t in events.list_targets_by_rule(Rule=name)["Targets"])
    assert targets_before, "the managed rule has no targets before the refused delete"

    try:
        events.delete_rule(Name=name)
        raise AssertionError("DeleteRule without Force removed a GuardDuty-managed rule")
    except ClientError as exc:
        err = exc.response["Error"]
    assert err["Code"] == "ManagedRuleException", f"DeleteRule on the managed rule gave {err['Code']!r}"
    expected = _MANAGED_REFUSAL.format(name=name)
    assert err["Message"] == expected, f"DeleteRule on the managed rule said {err['Message']!r}"

    after = events.describe_rule(Name=name)
    assert after.get("ManagedBy") == _PLAN_PRINCIPAL, f"ManagedBy after refusal: {after.get('ManagedBy')!r}"
    assert after["State"] == "ENABLED", f"managed rule state after refusal: {after['State']!r}"
    assert after["EventPattern"] == before["EventPattern"], "the refused delete changed the pattern"
    targets_after = sorted(t["Id"] for t in events.list_targets_by_rule(Rule=name)["Targets"])
    assert targets_after == targets_before, f"targets changed: {targets_before!r} -> {targets_after!r}"
    still = gd.get_malware_protection_plan(MalwareProtectionPlanId=plan_id)["Status"]
    assert still == "ACTIVE", f"the plan reads {still!r} after the refused delete"

    events.delete_rule(Name=own)
    try:
        leftover = events.describe_rule(Name=own)
        raise AssertionError(f"the customer rule survived its DeleteRule: {leftover.get('State')!r}")
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
    assert code == "ResourceNotFoundException", f"describing the deleted customer rule gave {code!r}"

    _retire_plan(ctx, gd, events, plan_id, bucket)


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
