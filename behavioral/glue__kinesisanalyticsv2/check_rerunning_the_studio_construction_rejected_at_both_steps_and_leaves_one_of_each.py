"""rerunning-the-studio-construction-rejected-at-both-steps-and-leaves-one-of-each."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "rerunning-the-studio-construction-rejected-at-both-steps-and-leaves-one-of-each"
GROUP = "environment-fidelity"
SERVICES = ["glue", "kinesisanalyticsv2"]


@tags("axis:rejection", "concern:negative-classes", "concern:e2e", "plane:control")
def run(ctx) -> None:
    """Re-issuing the Glue database and Studio notebook creates against names that already exist is
    refused at both steps with exact codes, and the account keeps exactly one database and one
    notebook, still wired together and untouched by the refused rerun.
    """
    kda = ctx.client("kinesisanalyticsv2")
    glue = ctx.client("glue")
    role = _studio_role(ctx)
    db = _glue_db(ctx)
    app = ctx.unique_name("sim2real-scn-flk-")
    config = {"ZeppelinApplicationConfiguration": {"CatalogConfiguration": {
        "GlueDataCatalogConfiguration": {"DatabaseARN": _db_arn(ctx, db)}}}}
    _create_app(ctx, ApplicationName=app, RuntimeEnvironment=_RUNTIME,
                ApplicationMode="INTERACTIVE", ServiceExecutionRole=role,
                ApplicationConfiguration=config)
    before = _describe(ctx, app)

    # The second run, step 1.
    got = _error(lambda: glue.create_database(DatabaseInput={"Name": db},
                                              Tags={"sim2real": CHECK}))
    assert got == ("AlreadyExistsException", "Database already exists."), (
        f"re-creating Glue database {db!r} answered {got!r}, expected "
        f"('AlreadyExistsException', 'Database already exists.')"
    )
    # The second run, step 2.
    got = _error(lambda: kda.create_application(
        ApplicationName=app, RuntimeEnvironment=_RUNTIME, ApplicationMode="INTERACTIVE",
        ServiceExecutionRole=role, ApplicationConfiguration=config,
        Tags=[{"Key": "sim2real", "Value": CHECK}]))
    want_message = f"Application '{app}' already exists."
    assert got == ("ResourceInUseException", want_message), (
        f"re-creating notebook {app!r} answered {got!r}, expected "
        f"('ResourceInUseException', {want_message!r})"
    )

    # One of each, still wired together, unchanged.
    dbs = [d["Name"] for page in glue.get_paginator("get_databases").paginate()
           for d in page["DatabaseList"] if d["Name"] == db]
    assert dbs == [db], f"after the rerun the catalog holds {dbs!r} under {db!r}"
    apps = []
    kwargs: dict = {}
    while True:
        page = kda.list_applications(**kwargs)
        apps.extend(a["ApplicationName"] for a in page["ApplicationSummaries"]
                    if a["ApplicationName"] == app)
        if not page.get("NextToken"):
            break
        kwargs["NextToken"] = page["NextToken"]
    assert apps == [app], f"after the rerun ListApplications holds {apps!r} under {app!r}"
    after = _describe(ctx, app)
    assert (after["ApplicationVersionId"], after["CreateTimestamp"]) == (
        before["ApplicationVersionId"], before["CreateTimestamp"]), (
        f"the refused rerun touched the notebook: version/created "
        f"{(before['ApplicationVersionId'], before['CreateTimestamp'])!r} -> "
        f"{(after['ApplicationVersionId'], after['CreateTimestamp'])!r}"
    )
    wired = _zeppelin(after)["CatalogConfigurationDescription"][
        "GlueDataCatalogConfigurationDescription"]["DatabaseARN"]
    assert wired == _db_arn(ctx, db), f"after the rerun the notebook points at {wired!r}"


# ===== self-contained plumbing =====
#: The trust policy that lets Kinesis Data Analytics assume the notebook's execution role.
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

#: The inline policy attached to the execution role (`studio-access`), granting the actions a
#: Studio notebook needs against Kinesis, Glue, S3, CloudWatch Logs and metrics.
_STUDIO_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["kinesis:*", "glue:*", "s3:*", "logs:*", "cloudwatch:*"],
        "Resource": "*",
    }],
})

#: The Studio runtime this check exercises.
_RUNTIME = "ZEPPELIN-FLINK-3_0"

#: Bound on the IAM-propagation retry around CreateApplication. No API reports when a fresh role
#: becomes assumable by the service, so the refusal itself is retried, and nothing else is.
_ASSUME_DEADLINE_S = 120
#: Bound on an application leaving DescribeApplication after DeleteApplication, kept under the
#: suite's cleanup budget: a never-started notebook has nothing running to drain.
_DELETE_DEADLINE_S = 45


def _error(fn) -> tuple[str, str]:
    """The AWS (code, message) fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel: an emulator accepting input
    real AWS rejects is the strongest signal there is, and a sentinel would hide it behind
    something that reads like a naming difference.
    """
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call succeeded where real AWS rejects it: {result!r}"[:600])


def _studio_role(ctx, *, trust: str = _TRUST, policy: str | None = _STUDIO_POLICY) -> str:
    """The notebook's execution role, trusted by Kinesis Data Analytics, with its cleanup registered."""
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-scn-flk-role-")
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=trust,
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(ctx, name))
    if policy is not None:
        iam.put_role_policy(RoleName=name, PolicyName="studio-access", PolicyDocument=policy)
    return arn


def _delete_role(ctx, name: str) -> None:
    iam = ctx.client("iam")
    for pol in iam.list_role_policies(RoleName=name)["PolicyNames"]:
        iam.delete_role_policy(RoleName=name, PolicyName=pol)
    iam.delete_role(RoleName=name)


def _create_app(ctx, **kwargs) -> dict:
    """CreateApplication, retrying ONLY the fresh-role refusal, and registering the delete.

    A role created seconds earlier is not yet assumable by the service, which answers
    `InvalidArgumentException: ... sufficient privileges to assume the role`. A fixed
    `sleep 15` would hide this; a bounded retry of that one refusal replaces it. The delete
    is registered as soon as the create returns, before any assertion can abort the check.
    """
    from botocore.exceptions import ClientError

    kda = ctx.client("kinesisanalyticsv2")
    deadline = time.monotonic() + _ASSUME_DEADLINE_S
    while True:
        try:
            detail = kda.create_application(
                Tags=[{"Key": "sim2real", "Value": CHECK}], **kwargs)["ApplicationDetail"]
        except ClientError as exc:
            if "assume the role" not in str(exc) or time.monotonic() >= deadline:
                raise
            time.sleep(5)
            continue
        ctx.on_cleanup(lambda n=kwargs["ApplicationName"]: _delete_app(ctx, n))
        return detail


def _app_gone(ctx, name: str) -> bool:
    from botocore.exceptions import ClientError

    try:
        ctx.client("kinesisanalyticsv2").describe_application(ApplicationName=name)
    except ClientError as exc:
        return exc.response["Error"]["Code"] == "ResourceNotFoundException"
    return False


def _delete_app(ctx, name: str) -> None:
    """Delete the application and wait for DescribeApplication to stop answering."""
    from botocore.exceptions import ClientError

    kda = ctx.client("kinesisanalyticsv2")
    try:
        detail = kda.describe_application(ApplicationName=name)["ApplicationDetail"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return
        raise
    if detail["ApplicationStatus"] != "DELETING":
        kda.delete_application(ApplicationName=name, CreateTimestamp=detail["CreateTimestamp"])
    deadline = time.monotonic() + _DELETE_DEADLINE_S
    while True:
        if _app_gone(ctx, name):
            return
        if time.monotonic() >= deadline:
            raise AssertionError(f"application {name} still described after {_DELETE_DEADLINE_S}s")
        time.sleep(3)


def _glue_db(ctx) -> str:
    """A Glue database under a minted name, with its delete registered. Returns the name."""
    glue = ctx.client("glue")
    name = ctx.unique_name("sim2real_scn_flk_db_")
    glue.create_database(
        DatabaseInput={"Name": name, "Description": "sim2real flink studio"},
        Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: ctx.client("glue").delete_database(Name=name))
    return name


def _db_arn(ctx, name: str) -> str:
    """The database ARN, composed from the target's own account and region."""
    return f"arn:aws:glue:{ctx.region}:{ctx.account}:database/{name}"


def _describe(ctx, name: str) -> dict:
    return ctx.client("kinesisanalyticsv2").describe_application(ApplicationName=name)[
        "ApplicationDetail"]


def _zeppelin(detail: dict) -> dict:
    """The Zeppelin configuration description, failing loudly when the block is missing."""
    cfg = detail.get("ApplicationConfigurationDescription") or {}
    assert "ZeppelinApplicationConfigurationDescription" in cfg, (
        f"a Studio application describes no ZeppelinApplicationConfigurationDescription; "
        f"configuration keys are {sorted(cfg)!r}"
    )
    return cfg["ZeppelinApplicationConfigurationDescription"]


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
