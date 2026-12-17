"""create-application-version-lifecycle-without-service-role-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-application-version-lifecycle-without-service-role-rejected"
GROUP = "application-lifecycle"
SERVICES = ["elasticbeanstalk"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the request to be refused, but it succeeded: {result!r}")


def _assumable_by_eb(ctx, iam):
    """A role whose trust admits only Elastic Beanstalk, for the legal neighbour request."""
    name = ctx.unique_name("sim2real-ebnorole-")[:64]
    doc = {
        "Version": "2012-10-17",
        "Statement": [{
            "Effect": "Allow",
            "Principal": {"Service": "elasticbeanstalk.amazonaws.com"},
            "Action": "sts:AssumeRole",
        }],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(doc), Tags=_TAG)["Role"]["Arn"]

    def _undo():
        try:
            iam.delete_role(RoleName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity":
                raise

    ctx.on_cleanup(_undo)
    assert re.fullmatch(r"arn:aws[a-z-]*:iam::\d{12}:role/" + re.escape(name), arn), (
        f"CreateRole returned an ARN not shaped as a role ARN ending in its name: {arn!r}"
    )
    return arn


def _listed(eb, name):
    return [a["ApplicationName"] for a in eb.describe_applications(ApplicationNames=[name])["Applications"]]


def _gone(eb, name, budget_s=120.0):
    """Delete the application when it exists and wait until it is no longer listed."""
    if _listed(eb, name):
        eb.delete_application(ApplicationName=name, TerminateEnvByForce=True)
    deadline = time.monotonic() + budget_s
    while _listed(eb, name):
        if time.monotonic() > deadline:
            raise AssertionError(f"application still listed {budget_s}s after its delete")
        time.sleep(2)


@tags("axis:rejection", "cap:c4", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateApplication with a version lifecycle rule but no ServiceRole is refused and creates no
    application; the same request naming a service role then creates it with that rule.

    Reference: https://docs.aws.amazon.com/elasticbeanstalk/latest/api/API_ApplicationResourceLifecycleConfig.html
    """
    eb = ctx.client("elasticbeanstalk")
    iam = ctx.client("iam")
    role_arn = _assumable_by_eb(ctx, iam)

    name = ctx.unique_name("sim2real-ebnorole-")
    rules = {"MaxCountRule": {"Enabled": True, "MaxCount": 4, "DeleteSourceFromS3": False},
             "MaxAgeRule": {"Enabled": False}}
    ctx.on_cleanup(lambda: _gone(eb, name))

    got = _refusal(lambda: eb.create_application(
        ApplicationName=name,
        Description="lifecycle rule without a role",
        ResourceLifecycleConfig={"VersionLifecycleConfig": rules},
        Tags=_TAG,
    ))
    assert got == ("InvalidParameterValue", "Parameter ServiceRole is invalid. Must be a valid IAM Role ARN."), (
        f"a version lifecycle rule without ServiceRole was refused as {got!r}"
    )
    assert _listed(eb, name) == [], (
        f"the refused CreateApplication still left an application: {_listed(eb, name)!r}"
    )

    created, delay = None, 2.0
    for attempt in range(8):
        try:
            created = eb.create_application(
                ApplicationName=name,
                Description="lifecycle rule without a role",
                ResourceLifecycleConfig={"ServiceRole": role_arn, "VersionLifecycleConfig": rules},
                Tags=_TAG,
            )["Application"]
            break
        except ClientError as exc:
            # A just-created role can be invisible to the service for a few seconds.
            if exc.response["Error"]["Code"] != "InvalidParameterValue" or attempt == 7:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 16.0)
    assert created and created["ApplicationName"] == name, f"neighbour create returned {created!r}"

    deadline = time.monotonic() + 60
    apps = eb.describe_applications(ApplicationNames=[name])["Applications"]
    while not apps and time.monotonic() < deadline:
        time.sleep(2)
        apps = eb.describe_applications(ApplicationNames=[name])["Applications"]
    assert len(apps) == 1, f"the accepted create is not listed: {len(apps)} application(s)"
    stored = apps[0]["ResourceLifecycleConfig"]
    assert stored.get("ServiceRole") == role_arn, "the accepted create did not keep its ServiceRole"
    count_rule = stored["VersionLifecycleConfig"]["MaxCountRule"]
    assert (count_rule.get("Enabled"), count_rule.get("MaxCount")) == (True, 4), (
        f"the accepted create stored MaxCountRule {count_rule!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
