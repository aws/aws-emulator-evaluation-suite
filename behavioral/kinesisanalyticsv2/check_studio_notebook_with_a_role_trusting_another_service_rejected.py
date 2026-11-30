"""studio-notebook-with-a-role-trusting-another-service-rejected."""

from __future__ import annotations

import json
import time

from behavioral_harness import tags

CHECK = "studio-notebook-with-a-role-trusting-another-service-rejected"
GROUP = "rejected-authorization"
SERVICES = ["kinesisanalyticsv2"]

_LAMBDA_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """An execution role whose trust policy names another service is refused on every attempt over
    a bounded window, with the exact code and message, while an identical role trusting the right
    service is accepted as control — because the service evaluates the trust policy by assuming it.
    """
    kda = ctx.client("kinesisanalyticsv2")
    good = _studio_role(ctx)
    wrong = _studio_role(ctx, trust=_LAMBDA_TRUST)
    cfg = {"ZeppelinApplicationConfiguration": {"CatalogConfiguration": _catalog(ctx, _glue_db(ctx))}}

    ok = ctx.unique_name("sim2real-scn-flk-")
    _create_app(ctx, ApplicationName=ok, RuntimeEnvironment=_RUNTIME, ApplicationMode="INTERACTIVE",
                ServiceExecutionRole=good, ApplicationConfiguration=cfg,
                Tags=[{"Key": "sim2real", "Value": CHECK}])
    # The wrong-trust role was created right after the good one, so it has had at least the good
    # role's propagation time. Refusal is then asserted on EVERY attempt over a further 30 s window:
    # a refusal that were only propagation would turn into an acceptance inside it.
    bad = ctx.unique_name("sim2real-scn-flk-")
    ctx.on_cleanup(lambda: _delete_app(ctx, bad))  # in case the target wrongly accepts it
    expected_refusal = (
        "InvalidArgumentException",
        f"Kinesis Analytics service doesn't have sufficient privileges to assume the role: "
        f"{wrong}. Please check the role provided.",
    )
    errors = []
    deadline = time.monotonic() + 30
    while True:
        errors.append(_error(lambda: kda.create_application(
            ApplicationName=bad, RuntimeEnvironment=_RUNTIME, ApplicationMode="INTERACTIVE",
            ServiceExecutionRole=wrong, ApplicationConfiguration=cfg,
            Tags=[{"Key": "sim2real", "Value": CHECK}])))
        if time.monotonic() >= deadline:
            break
        time.sleep(2)
    assert set(errors) == {expected_refusal}, (
        f"CreateApplication with a lambda-trusting role answered {errors!r}, expected only "
        f"{expected_refusal!r}"
    )
    missing = _error(lambda: ctx.client("kinesisanalyticsv2").describe_application(
        ApplicationName=bad))
    expected_missing = ("ResourceNotFoundException", f"Application '{bad}' does not exist.")
    assert missing == expected_missing, (
        f"the refused notebook {bad!r} describes as {missing!r}, expected {expected_missing!r}"
    )
    detail = _describe(ctx, ok)
    assert detail["ServiceExecutionRole"] == good, (
        f"the control notebook's role is {detail['ServiceExecutionRole']!r}, expected {good!r}"
    )


#: The trust policy a Studio notebook's execution role needs: the service itself as principal.
_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Principal": {"Service": "kinesisanalytics.amazonaws.com"},
        "Action": "sts:AssumeRole",
    }],
})

#: An inline policy granting the role access to the services a Studio notebook touches.
_STUDIO_POLICY = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{
        "Effect": "Allow",
        "Action": ["kinesis:*", "glue:*", "s3:*", "logs:*", "cloudwatch:*"],
        "Resource": "*",
    }],
})

#: A Studio runtime.
_RUNTIME = "ZEPPELIN-FLINK-3_0"

#: Bound on the IAM-propagation retry around CreateApplication. No API reports when a fresh role
#: becomes assumable by the service, so the refusal itself is retried, and nothing else is.
_ASSUME_DEADLINE_S = 120
#: Bound on an application leaving DescribeApplication after DeleteApplication.
_DELETE_DEADLINE_S = 180


def _error(fn) -> tuple[str, str]:
    """The AWS (Code, Message) fn() raises.

    Raises when the call SUCCEEDS instead of returning a falsy sentinel: an emulator accepting input
    real AWS rejects is the strongest signal there is, and a sentinel would hide it behind
    something that reads like a naming difference.
    """
    from botocore.exceptions import ClientError

    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"the call succeeded where real AWS rejects it: {result!r}"[:600])


def _poll(probe, predicate, *, timeout_s=60.0, interval_s=2.0, description="condition"):
    """Poll probe() until predicate(result) holds; return the result, or fail quoting the last one."""
    deadline = time.monotonic() + timeout_s
    while True:
        last = probe()
        if predicate(last):
            return last
        if time.monotonic() >= deadline:
            raise AssertionError(f"{description} not met within {timeout_s}s; last: {last!r}"[:900])
        time.sleep(interval_s)


def _studio_role(ctx, *, trust: str = _TRUST, policy: str | None = _STUDIO_POLICY) -> str:
    """The notebook's execution role, with its cleanup registered."""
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
    `InvalidArgumentException: ... sufficient privileges to assume the role`; a bounded retry of
    that one refusal is the correct handling. The delete is registered as soon as the create
    returns, before any assertion can abort the check.
    """
    from botocore.exceptions import ClientError

    kda = ctx.client("kinesisanalyticsv2")
    deadline = time.monotonic() + _ASSUME_DEADLINE_S
    while True:
        try:
            detail = kda.create_application(**kwargs)["ApplicationDetail"]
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


def _delete_app(ctx, name: str) -> bool:
    """Delete the application and wait for DescribeApplication to stop answering. True when gone."""
    from botocore.exceptions import ClientError

    kda = ctx.client("kinesisanalyticsv2")
    try:
        detail = kda.describe_application(ApplicationName=name)["ApplicationDetail"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "ResourceNotFoundException":
            return True
        raise
    if detail["ApplicationStatus"] != "DELETING":
        kda.delete_application(ApplicationName=name, CreateTimestamp=detail["CreateTimestamp"])
    deadline = time.monotonic() + _DELETE_DEADLINE_S
    while True:
        if _app_gone(ctx, name):
            return True
        if time.monotonic() >= deadline:
            raise AssertionError(f"application {name} still described after {_DELETE_DEADLINE_S}s")
        time.sleep(3)


def _glue_db(ctx) -> str:
    """A Glue database under a minted name, with its delete registered. Returns the name."""
    glue = ctx.client("glue")
    name = ctx.unique_name("sim2real_scn_flk_db_")
    glue.create_database(DatabaseInput={"Name": name, "Description": "sim2real flink studio"},
                          Tags={"sim2real": CHECK})
    ctx.on_cleanup(lambda: ctx.client("glue").delete_database(Name=name))
    return name


def _db_arn(ctx, name: str) -> str:
    """The database ARN, composed from the target's own identity."""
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


def _catalog(ctx, db: str) -> dict:
    """The CatalogConfiguration block a Studio notebook needs. A Studio notebook REQUIRES a
    resolvable Glue database: with the block omitted, CreateApplication resolves the database named
    `default`, so a check that omitted it would depend on whether this account happens to hold one."""
    return {"GlueDataCatalogConfiguration": {"DatabaseARN": _db_arn(ctx, db)}}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
