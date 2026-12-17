"""list-platform-versions-platform-arn-grant-lists-no-platforms."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-platform-versions-platform-arn-grant-lists-no-platforms"
GROUP = "authorization"
SERVICES = ["elasticbeanstalk"]

# Platform names are AWS-published; the narrow grant names one family by ARN prefix.
_FAMILY = "Python"


def _gone(fn, *not_found: str):
    """Teardown running ``fn``; only the named not-found codes count as already deleted."""

    def run_it() -> None:
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_it


def _drop_role(iam, role_name: str) -> None:
    for policy in iam.list_role_policies(RoleName=role_name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role_name, PolicyName=policy)
    iam.delete_role(RoleName=role_name)


def _lister(ctx, tag: str, resource: str):
    """A role granted ListPlatformVersions on ``resource`` only, and an Elastic Beanstalk client as it."""
    iam = ctx.client("iam")
    name = ctx.unique_name(f"sim2real-ebplat-{tag}-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_gone(lambda: _drop_role(iam, name), "NoSuchEntity"))
    iam.put_role_policy(RoleName=name, PolicyName="list-platforms", PolicyDocument=json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "elasticbeanstalk:ListPlatformVersions", "Resource": resource}],
    }))

    sts = ctx.client("sts")
    pause = 1.0
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=arn, RoleSessionName=f"eb-platforms-{tag}")["Credentials"]
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
            time.sleep(pause)
            pause = min(pause * 2, 8.0)
    return ctx.client("elasticbeanstalk", creds={
        "aws_access_key_id": creds["AccessKeyId"],
        "aws_secret_access_key": creds["SecretAccessKey"],
        "aws_session_token": creds["SessionToken"],
    })


def _platform_arns(eb) -> list[str]:
    arns: list[str] = []
    token = None
    for _ in range(20):
        kwargs = {"MaxRecords": 100}
        if token:
            kwargs["NextToken"] = token
        page = eb.list_platform_versions(**kwargs)
        arns += [p["PlatformArn"] for p in page["PlatformSummaryList"]]
        token = page.get("NextToken")
        if not token:
            return arns
    raise AssertionError(f"ListPlatformVersions still paging after 20 pages ({len(arns)} platforms)")


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """ListPlatformVersions under a grant on one family's platform ARNs answers with an empty list,
    not that family; the same call under a "*" grant lists the AWS platforms, that family included.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/AWSHowTo.iam.policies.actions.html
    """
    family_arn = f"arn:aws:elasticbeanstalk:{ctx.region}::platform/{_FAMILY}"

    # The narrow role is made first, so it has had at least as long to take effect as the wide one.
    narrow = _lister(ctx, "family", f"{family_arn}*")
    wide = _lister(ctx, "all", "*")

    # The inline policies have no readiness signal: poll the wide grant until it lists.
    deadline = time.monotonic() + 120
    while True:
        try:
            everything = _platform_arns(wide)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or time.monotonic() > deadline:
                raise
            everything = []
        if everything or time.monotonic() > deadline:
            break
        time.sleep(2)
    in_family = [a for a in everything if a.startswith(family_arn)]
    assert in_family, (
        f"the '*' grant must list {_FAMILY!r} platforms; it listed {len(everything)} platforms, none in it"
    )

    # Three consecutive reads after the wide grant took effect: the narrow listing stays empty.
    for read in range(3):
        listed = _platform_arns(narrow)
        assert listed == [], (
            f"read {read + 1}: a grant on {_FAMILY!r} platform ARNs must list no platform, "
            f"listed {len(listed)}, first {listed[:3]!r}"
        )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
