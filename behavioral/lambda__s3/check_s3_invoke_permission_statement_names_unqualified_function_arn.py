"""s3-invoke-permission-statement-names-unqualified-function-arn."""

from __future__ import annotations

import io
import json
import time
import zipfile


from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "s3-invoke-permission-statement-names-unqualified-function-arn"
GROUP = "arn-resolution"
SERVICES = ['lambda', 's3']


_XSVC_PREFIX = "sim2real-xsvc-"


def _tags_kv():
    return [{"Key": "sim2real", "Value": "streaming-and-iot"},
            {"Key": "sim2real:managed", "Value": "true"}]


def _xname(ctx, kind):
    """A unique resource name: sim2real-xsvc-<kind>-<uuid>."""
    return ctx.unique_name(f"{_XSVC_PREFIX}{kind}-")


def _poll_until(probe, predicate, *, timeout_s=60.0, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result, or raise."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = probe()
        if predicate(last):
            return last
        time.sleep(interval_s)
    raise AssertionError(f"{description} not met within {timeout_s}s. Last result: {last!r}")


def _retry_client_error(fn, *, codes, timeout_s=120.0, interval_s=5.0, description="call"):
    """Call fn() until it stops raising one of *codes*, with a bounded deadline.

    A propagation window, never a bare sleep: a freshly created role is not immediately assumable
    by Lambda, and a freshly added Lambda resource policy is not immediately visible to S3's
    destination validator. The deadline is the assertion.
    """
    deadline = time.monotonic() + timeout_s
    tries = 0
    while True:
        tries += 1
        try:
            return fn(), tries
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in codes or time.monotonic() >= deadline:
                raise AssertionError(
                    f"{description} still failing with {code} after {timeout_s}s: {exc}"
                ) from exc
        time.sleep(interval_s)


def _teardown(fn, *not_found):
    """Run a teardown step; raise unless the only failure is one of the resource's own *not_found* codes."""
    try:
        fn()
    except ClientError as exc:
        if exc.response["Error"]["Code"] not in not_found:
            raise


def _create_role(ctx, service, *, managed=(), inline=None, kind="role"):
    """Create an IAM role trusted by *service*, register its teardown, return {name, arn}."""
    iam = ctx.client("iam")
    name = _xname(ctx, kind)
    arn = iam.create_role(
        RoleName=name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Principal": {"Service": service},
                           "Action": "sts:AssumeRole"}],
        }),
        Tags=_tags_kv(),
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: _delete_role(ctx, name))
    for pol in managed:
        iam.attach_role_policy(RoleName=name, PolicyArn=pol)
    if inline is not None:
        iam.put_role_policy(RoleName=name, PolicyName="inline",
                            PolicyDocument=json.dumps(inline))
    return {"name": name, "arn": arn}


def _delete_role(ctx, name):
    """Detach the managed policies and drop the inline ones first — IAM refuses otherwise."""
    iam = ctx.client("iam")
    try:
        attached = iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]
        inline = iam.list_role_policies(RoleName=name)["PolicyNames"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise
        return
    for pol in attached:
        _teardown(lambda p=pol: iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"]),
                 "NoSuchEntity")
    for pol_name in inline:
        _teardown(lambda n=pol_name: iam.delete_role_policy(RoleName=name, PolicyName=n),
                 "NoSuchEntity")
    _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")


def _zip_source(source):
    """The Lambda deployment package, built in process.

    No asset and no layer: a bootstrap-bucket Code.S3Bucket/S3Key reference does not resolve in
    an arbitrary account, and fails on real AWS with a NoSuchKey that reads like a fidelity gap.
    """
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lambda_function.py", source)
    return buf.getvalue()


def _create_function(ctx, name, role_arn, source, *, timeout=30):
    """create_function with the bounded retry a fresh role needs, plus its teardown.

    A role is not immediately assumable by Lambda, and CreateFunction then fails
    InvalidParameterValueException "The role defined for the function cannot be assumed by Lambda"
    until the trust relationship propagates.
    """
    lam = ctx.client("lambda")
    kwargs = dict(FunctionName=name, Runtime="python3.12", Role=role_arn,
                  Handler="lambda_function.handler", Timeout=timeout,
                  Code={"ZipFile": _zip_source(source)}, Tags={"sim2real": "streaming-and-iot"})
    # The log group is reaped in its OWN cleanup, registered FIRST so LIFO pops it LAST — after the
    # function is gone, because a stream buffered by an invocation that already returned can be
    # flushed after the delete and RECREATE the group. `delete_function` never removes it, so a
    # check that does not do this leaks one log group per run that nothing else will ever collect.
    ctx.on_cleanup(lambda: _reap_log_group(ctx, f"/aws/lambda/{name}"))
    ctx.on_cleanup(lambda: _teardown(lambda: lam.delete_function(FunctionName=name),
                                     "ResourceNotFoundException"))
    created, _tries = _retry_client_error(
        lambda: lam.create_function(**kwargs),
        codes=("InvalidParameterValueException",), timeout_s=180.0,
        description=f"create_function {name} (role assumable by Lambda)")
    return created


def _reap_log_group(ctx, name, *, reads=3, interval_s=4.0, budget_s=180.0):
    """Delete log group *name* until *reads* consecutive reads find it absent.

    Raises if it is still coming back when the budget runs out, rather than reporting a clean
    teardown that left it behind.
    """
    logs = ctx.client("logs")
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = [g["logGroupName"] for g in logs.describe_log_groups(
            logGroupNamePrefix=name).get("logGroups") or []]
        if name in groups:
            absent = 0
            _teardown(lambda: logs.delete_log_group(logGroupName=name), "ResourceNotFoundException")
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} still present after {budget_s}s of deletes")
            time.sleep(interval_s)


def _wait_active(ctx, name, timeout_s=300.0):
    """Poll until the function reports Active. A VPC attachment is the slow case."""
    return _poll_until(
        lambda: ctx.client("lambda").get_function_configuration(FunctionName=name)["State"],
        lambda s: s == "Active", timeout_s=timeout_s, interval_s=5.0,
        description=f"function {name} Active")


def _create_bucket(ctx, kind="bucket"):
    """A bucket in ctx.region, plus its teardown."""
    s3 = ctx.client("s3")
    name = _xname(ctx, kind)
    kwargs = {"Bucket": name}
    # us-east-1 is the one region CreateBucket rejects a LocationConstraint for; everywhere else
    # it is required.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, name))
    return name


def _empty_and_delete_bucket(ctx, bucket):
    """Empty then delete. NoSuchBucket is not a failure — the bucket may already be gone."""
    s3 = ctx.client("s3")
    try:
        for page in s3.get_paginator("list_object_versions").paginate(Bucket=bucket):
            objs = [{"Key": v["Key"], "VersionId": v["VersionId"]}
                    for v in (page.get("Versions") or []) + (page.get("DeleteMarkers") or [])]
            if objs:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": objs})
        s3.delete_bucket(Bucket=bucket)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchBucket":
            raise


#: The function under test needs no behavior of its own: only its identity (name, ARN, role)
#: is relevant to the policy AddPermission assembles.
_HANDLER_SRC = "def handler(event, context):\n    return {'ok': True}\n"


def _pipeline(ctx, bucket):
    """A function, its role and read/write access to *bucket*. Returns {name, arn, role}."""
    role = _create_role(
        ctx, "lambda.amazonaws.com", kind="conv-role",
        managed=("arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",),
        inline={"Version": "2012-10-17", "Statement": [
            {"Effect": "Allow", "Action": ["s3:GetObject", "s3:PutObject"],
             "Resource": f"arn:aws:s3:::{bucket}/*"}]})
    name = _xname(ctx, "conv")
    created = _create_function(ctx, name, role["arn"], _HANDLER_SRC, timeout=60)
    _wait_active(ctx, name)
    return {"name": name, "arn": created["FunctionArn"], "role": role}


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """AddPermission takes a function NAME and a source ARN, but stores the function's
    unqualified ARN as the statement's Resource and the SourceArn as an ArnLike condition, under
    a policy whose Id is the literal "default" — a derivation visible only on reading it back.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/access-control-resource-based.html
    """
    lam = ctx.client("lambda")
    bucket = _create_bucket(ctx, "etl")
    pipe = _pipeline(ctx, bucket)
    bucket_arn = f"arn:aws:s3:::{bucket}"

    added = lam.add_permission(
        FunctionName=pipe["name"], StatementId="s3invoke", Action="lambda:InvokeFunction",
        Principal="s3.amazonaws.com", SourceArn=bucket_arn)
    echoed = json.loads(added["Statement"])
    assert echoed["Sid"] == "s3invoke", (
        f"AddPermission echoes the statement it stored; its Sid reads {echoed.get('Sid')!r}"
    )

    policy = json.loads(lam.get_policy(FunctionName=pipe["name"])["Policy"])
    assert policy["Id"] == "default", (
        f"a Lambda resource policy assembled by AddPermission carries the literal Id 'default'; it "
        f"reads {policy.get('Id')!r}"
    )
    assert policy["Version"] == "2012-10-17", (
        f"the assembled policy's Version reads {policy.get('Version')!r}"
    )
    stmts = policy["Statement"]
    assert len(stmts) == 1, f"expected exactly one statement, the policy holds {stmts!r}"
    stmt = stmts[0]
    assert stmt["Principal"] == {"Service": "s3.amazonaws.com"}, (
        f"the principal reads {stmt['Principal']!r}; a bare string principal is a different document"
    )
    assert stmt["Action"] == "lambda:InvokeFunction", (
        f"the action reads {stmt['Action']!r}, expected the single string that was sent, not a list"
    )
    assert stmt["Effect"] == "Allow", f"the effect reads {stmt['Effect']!r}"
    # The derivation: a NAME went in, the unqualified ARN came out. Not the versioned one.
    assert stmt["Resource"] == pipe["arn"], (
        f"the statement's Resource reads {stmt['Resource']!r}; AddPermission was given the function "
        f"NAME {pipe['name']!r} and must store the unqualified function ARN {pipe['arn']!r}"
    )
    assert ":function:" in stmt["Resource"] and not stmt["Resource"].endswith(":$LATEST"), (
        f"the stored Resource must be the unqualified ARN, with no version or alias qualifier; it "
        f"reads {stmt['Resource']!r}"
    )
    # SourceArn becomes a CONDITION, and specifically ArnLike rather than ArnEquals.
    assert stmt["Condition"] == {"ArnLike": {"AWS:SourceArn": bucket_arn}}, (
        f"the SourceArn must be stored as an ArnLike condition on AWS:SourceArn; the statement "
        f"carries {stmt.get('Condition')!r}. An emulator that drops the condition has granted every "
        f"bucket in the account the right to invoke this function"
    )
    assert stmt == echoed, (
        f"the statement AddPermission echoed and the one GetPolicy reports must be the same object; "
        f"echoed {echoed!r} versus stored {stmt!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
