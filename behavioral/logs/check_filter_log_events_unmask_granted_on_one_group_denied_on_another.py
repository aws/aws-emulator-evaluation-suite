"""filter-log-events-unmask-granted-on-one-group-denied-on-another."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "filter-log-events-unmask-granted-on-one-group-denied-on-another"
GROUP = "data-protection"
SERVICES = ["logs"]

_EMAIL_ID = "arn:aws:dataprotection::aws:data-identifier/EmailAddress"
_SESSION = "sim2real-unmask-scope"


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) ``fn`` is refused with; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _masking_policy(name: str) -> str:
    return json.dumps(
        {
            "Name": name,
            "Version": "2021-06-01",
            "Statement": [
                {
                    "Sid": "find",
                    "DataIdentifier": [_EMAIL_ID],
                    "Operation": {"Audit": {"FindingsDestination": {}}},
                },
                {
                    "Sid": "mask",
                    "DataIdentifier": [_EMAIL_ID],
                    "Operation": {"Deidentify": {"MaskConfig": {}}},
                },
            ],
        }
    )


def _messages(logs, group: str, term: str, **extra) -> list[str]:
    """The message of every event matching ``term``, across all pages."""
    out: list[str] = []
    kwargs = {"logGroupName": group, "filterPattern": f'"{term}"', **extra}
    while True:
        page = logs.filter_log_events(**kwargs)
        out.extend(e["message"] for e in page["events"])
        token = page.get("nextToken")
        if not token:
            return out
        kwargs["nextToken"] = token


def _ingest_masked(ctx, logs, group: str, stream: str, label: str) -> tuple[str, str]:
    """Write fresh events until one is stored masked; returns (term, original) of that event."""
    deadline = time.monotonic() + min(240.0, max(30.0, (ctx.time_left() or 600.0) - 150.0))
    attempt = 0
    while True:
        attempt += 1
        term = f"{label}-{attempt:03d}"
        original = f"{term} reach {label}{attempt}@example.org"
        logs.put_log_events(
            logGroupName=group,
            logStreamName=stream,
            logEvents=[{"timestamp": int(time.time() * 1000), "message": original}],
        )
        settle = time.monotonic() + 20.0
        while True:
            seen = _messages(logs, group, term)
            if seen or time.monotonic() >= settle:
                break
            time.sleep(2.0)
        if seen and seen[0] != original:
            return term, original
        if time.monotonic() > deadline:
            raise AssertionError(f"no event in {label!r} was stored masked; last read {seen!r}")
        time.sleep(2.0)


@tags("axis:rejection", "cap:c7", "concern:data-plane", "concern:negative-classes", "dp:api",
      "plane:data")
def run(ctx) -> None:
    """A caller granted logs:Unmask on one log group reads its masked events unmasked through
    FilterLogEvents, and is refused unmask=true with AccessDeniedException on a group outside it.

    Reference: https://docs.aws.amazon.com/AmazonCloudWatch/latest/logs/mask-sensitive-log-data.html
    """
    logs = ctx.client("logs")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    stream = "app"

    groups = {}
    for label in ("granted", "withheld"):
        name = ctx.unique_name(f"sim2real-behav-lg-{label}-")
        logs.create_log_group(logGroupName=name, tags={"sim2real": CHECK})
        ctx.on_cleanup(
            _teardown(lambda n=name: logs.delete_log_group(logGroupName=n),
                      "ResourceNotFoundException")
        )
        logs.create_log_stream(logGroupName=name, logStreamName=stream)
        logs.put_data_protection_policy(
            logGroupIdentifier=name, policyDocument=_masking_policy(ctx.unique_name("sim2real-dp-"))
        )
        ctx.on_cleanup(
            _teardown(lambda n=name: logs.delete_data_protection_policy(logGroupIdentifier=n),
                      "ResourceNotFoundException")
        )
        groups[label] = name

    arn = {}
    for label, name in groups.items():
        listed = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        group_arn = [g["arn"] for g in listed if g["logGroupName"] == name]
        assert len(group_arn) == 1, (
            f"DescribeLogGroups should list the new {label} group once, got {len(group_arn)}"
        )
        arn[label] = group_arn[0].removesuffix(":*")
        assert re.fullmatch(
            rf"arn:[^:]+:logs:{re.escape(ctx.region)}:{ctx.account}:log-group:{re.escape(name)}",
            arn[label],
        ), f"the {label} group's ARN does not name its Region, account and name: {arn[label]!r}"
    role_name = ctx.unique_name("sim2real-behav-unmask-scope-")
    role = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": ctx.account},
                "Action": "sts:AssumeRole",
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))
    role_shape = rf"arn:[^:]+:iam::{ctx.account}:role/{re.escape(role_name)}"
    assert re.fullmatch(role_shape, role["Arn"]), (
        f"CreateRole returned an ARN that does not name the account and role: {role['Arn']!r}"
    )
    iam.put_role_policy(
        RoleName=role_name,
        PolicyName="read-both-unmask-one",
        PolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Action": "logs:FilterLogEvents",
                    "Resource": [arn["granted"], arn["withheld"]],
                },
                {
                    "Effect": "Allow",
                    "Action": "logs:Unmask",
                    "Resource": [arn["granted"], f"{arn['granted']}:*"],
                },
            ],
        }),
    )
    ctx.on_cleanup(
        _teardown(
            lambda: iam.delete_role_policy(RoleName=role_name, PolicyName="read-both-unmask-one"),
            "NoSuchEntity",
        )
    )

    term_g, original_g = _ingest_masked(ctx, logs, groups["granted"], stream, "granted")
    term_w, original_w = _ingest_masked(ctx, logs, groups["withheld"], stream, "withheld")

    assumed = None
    for attempt in range(10):  # a new role is assumable only once IAM has propagated it
        try:
            assumed = sts.assume_role(RoleArn=role["Arn"], RoleSessionName=_SESSION)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 15.0))
    session_arn = assumed["AssumedRoleUser"]["Arn"]
    assert re.fullmatch(
        rf"arn:[^:]+:sts::{ctx.account}:assumed-role/{re.escape(role_name)}/{_SESSION}", session_arn
    ), f"AssumeRole returned a session ARN that does not name the role and session: {session_arn!r}"
    creds = assumed["Credentials"]
    caller = ctx.client("logs", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })

    unmasked: list[str] = []
    for attempt in range(10):  # the role's inline policy reaches logs after IAM propagates it
        try:
            unmasked = _messages(caller, groups["granted"], term_g, unmask=True)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDeniedException" or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 15.0))
    assert unmasked == [original_g], (
        f"unmask=true on the granted group should return {[original_g]!r}, got {unmasked!r}"
    )

    masked_w = _messages(caller, groups["withheld"], term_w)
    assert len(masked_w) == 1 and masked_w[0] != original_w and "@example.org" not in masked_w[0], (
        f"a plain read of the withheld group should return its one event masked, got {masked_w!r}"
    )

    code, message = _refusal(
        lambda: caller.filter_log_events(
            logGroupName=groups["withheld"], filterPattern=f'"{term_w}"', unmask=True
        )
    )
    expected = (
        f"User: {session_arn} is not authorized to perform: logs:Unmask on resource: "
        f"{arn['withheld']} because no identity-based policy allows the logs:Unmask action"
    )
    assert (code, message) == ("AccessDeniedException", expected), (
        f"unmask=true outside the granted group: expected AccessDeniedException {expected!r}, "
        f"got {code!r} {message!r}"
    )

    again = _messages(caller, groups["granted"], term_g, unmask=True)
    assert again == [original_g], (
        f"after the refusal the granted group still unmasks; expected {[original_g]!r}, "
        f"got {again!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
