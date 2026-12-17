"""create-application-lifecycle-config-reads-back-through-describe-applications."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-application-lifecycle-config-reads-back-through-describe-applications"
GROUP = "application-lifecycle"
SERVICES = ["elasticbeanstalk"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _lifecycle_role(ctx, iam):
    """A role only Elastic Beanstalk may assume, returned by its ARN; deleted at the end."""
    name = ctx.unique_name("sim2real-ebapp-lc-")[:64]
    trust = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "elasticbeanstalk.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(
        RoleName=name, AssumeRolePolicyDocument=json.dumps(trust), Tags=_TAG
    )["Role"]["Arn"]

    def _drop():
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_drop)
    assert re.fullmatch(r"arn:aws[a-z-]*:iam::\d{12}:role/" + re.escape(name), arn), (
        f"CreateRole returned an ARN not shaped as a role ARN ending in its name: {arn!r}"
    )
    return arn


def _app(eb, name):
    apps = eb.describe_applications(ApplicationNames=[name])["Applications"]
    return apps[0] if apps else None


def _remove_app(eb, name, budget_s=120.0):
    """Delete the application if it exists, then wait until DescribeApplications no longer lists it."""
    if _app(eb, name) is not None:
        eb.delete_application(ApplicationName=name, TerminateEnvByForce=True)
    deadline = time.monotonic() + budget_s
    while _app(eb, name) is not None:
        if time.monotonic() > deadline:
            raise AssertionError(f"application still listed {budget_s}s after DeleteApplication")
        time.sleep(2)


def _create_when_role_visible(eb, **req):
    """CreateApplication, retried while IAM has not yet propagated the new role (bounded)."""
    delay = 2.0
    for attempt in range(8):
        try:
            return eb.create_application(**req)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    raise AssertionError("unreachable")


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every member CreateApplication sets (name, description, service role and both version
    lifecycle rules) is what a later DescribeApplications returns.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/dg/applications-lifecycle.html
    """
    eb = ctx.client("elasticbeanstalk")
    iam = ctx.client("iam")
    role_arn = _lifecycle_role(ctx, iam)

    name = ctx.unique_name("sim2real-ebapp-lc-")
    description = "retains seven versions, prunes none by age"
    rules = {
        "MaxCountRule": {"Enabled": True, "MaxCount": 7, "DeleteSourceFromS3": False},
        "MaxAgeRule": {"Enabled": False, "MaxAgeInDays": 45, "DeleteSourceFromS3": True},
    }
    ctx.on_cleanup(lambda: _remove_app(eb, name))
    created = _create_when_role_visible(
        eb,
        ApplicationName=name,
        Description=description,
        ResourceLifecycleConfig={"ServiceRole": role_arn, "VersionLifecycleConfig": rules},
        Tags=_TAG,
    )["Application"]
    assert created["ApplicationName"] == name, (
        f"CreateApplication named the application {created.get('ApplicationName')!r}, not {name!r}"
    )

    deadline = time.monotonic() + 60
    seen = _app(eb, name)
    while seen is None and time.monotonic() < deadline:
        time.sleep(2)
        seen = _app(eb, name)
    assert seen is not None, "DescribeApplications never listed the application CreateApplication made"

    assert seen["ApplicationName"] == name, f"read back name {seen.get('ApplicationName')!r}"
    assert seen.get("Description") == description, (
        f"read back Description {seen.get('Description')!r}, expected {description!r}"
    )
    lifecycle = seen["ResourceLifecycleConfig"]
    assert lifecycle.get("ServiceRole") == role_arn, (
        f"read back ServiceRole {lifecycle.get('ServiceRole')!r}, expected the role the create named"
    )
    stored = lifecycle["VersionLifecycleConfig"]
    for rule, want in rules.items():
        got = stored.get(rule)
        assert got == want, f"read back {rule} {got!r}, expected {want!r}"

    _remove_app(eb, name)
    assert _app(eb, name) is None, "application still listed after DeleteApplication"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
