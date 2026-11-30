"""s3-notification-config-rejects-permission-scoped-to-a-different-bucket."""

from __future__ import annotations

import io
import json
import time
import zipfile


from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "s3-notification-config-rejects-permission-scoped-to-a-different-bucket"
GROUP = "permission-chain"
SERVICES = ['lambda', 's3']


# ===== helpers =====

_XSVC_PREFIX = "sim2real-xsvc-"


def _tags_kv():
    return [{"Key": "sim2real", "Value": "s3-lambda-notification"},
            {"Key": "sim2real:managed", "Value": "true"}]


def _xname(ctx, kind):
    """A unique, cleanup-visible resource name: sim2real-xsvc-<kind>-<uuid>."""
    return ctx.unique_name(f"{_XSVC_PREFIX}{kind}-")


def _err(fn):
    """The AWS (code, message) fn() raises.

    Raises when the call SUCCEEDS rather than returning a falsy sentinel: a target accepting
    input real AWS rejects is the strongest signal there is, and a sentinel would turn it into
    something that reads like a naming difference.
    """
    try:
        result = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"the call succeeded; real AWS rejects it, got {result!r}")


def _teardown(undo, *not_found: str):
    """A cleanup running undo() where a failed delete raises; only the given not-found codes mean
    the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _create_role(ctx, service, *, managed=(), kind="role"):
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
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    for pol in managed:
        iam.attach_role_policy(RoleName=name, PolicyArn=pol)
        ctx.on_cleanup(_teardown(
            lambda p=pol: iam.detach_role_policy(RoleName=name, PolicyArn=p), "NoSuchEntity"))
    return {"name": name, "arn": arn}


def _zip_source(source):
    """The Lambda deployment package, built in process."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lambda_function.py", source)
    return buf.getvalue()


#: The notifier never fires in this check: the claim is about the permission S3 demands before it
#: will accept a notification configuration naming the function, not about handler behavior.
_HANDLER_SRC = "def handler(event, context):\n    return None\n"


def _retry_client_error(fn, *, codes, timeout_s=180.0, interval_s=5.0, description="call"):
    """Call fn() until it stops raising one of *codes*, with a bounded deadline.

    A propagation window, never a bare sleep: a freshly created role is not immediately assumable
    by Lambda. The deadline is the assertion.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in codes or time.monotonic() >= deadline:
                raise AssertionError(
                    f"{description} still failing with {code} after {timeout_s}s: {exc}"
                ) from exc
        time.sleep(interval_s)


def _create_function(ctx, name, role_arn):
    """create_function with the bounded retry a fresh role needs, plus its teardown.

    A role is not immediately assumable by Lambda, and CreateFunction then fails
    InvalidParameterValueException "The role defined for the function cannot be assumed by Lambda".
    """
    lam = ctx.client("lambda")
    kwargs = dict(FunctionName=name, Runtime="python3.12", Role=role_arn,
                  Handler="lambda_function.handler", Timeout=30,
                  Code={"ZipFile": _zip_source(_HANDLER_SRC)}, Tags={"sim2real": "s3-lambda-notification"})
    # The log group is reaped in its OWN cleanup, registered FIRST so LIFO pops it LAST — after the
    # function is gone, because a stream buffered by an invocation that already returned can be
    # flushed after the delete and RECREATE the group.
    ctx.on_cleanup(lambda: _reap_log_group(ctx, f"/aws/lambda/{name}"))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    return _retry_client_error(
        lambda: lam.create_function(**kwargs),
        codes=("InvalidParameterValueException",),
        description=f"create_function {name} (role assumable by Lambda)")


def _reap_log_group(ctx, name, rounds=3, window_s=12.0):
    """Delete a Lambda log group until it stays gone; True once a window passes with no reappearance.

    Bounded, so a target that recreates it forever raises instead of hanging.
    """
    logs = ctx.client("logs")
    for _ in range(rounds):
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise
        deadline, back = time.monotonic() + window_s, False
        while time.monotonic() < deadline:
            groups = [g["logGroupName"] for g in logs.describe_log_groups(
                logGroupNamePrefix=name).get("logGroups") or []]
            if name in groups:
                back = True
                break
            time.sleep(4.0)
        if not back:
            return
    raise AssertionError(f"log group {name} kept reappearing after {rounds} deletes")


def _wait_active(ctx, name, timeout_s=300.0):
    """Poll until the function reports Active. A VPC attachment is the slow case."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        last = ctx.client("lambda").get_function_configuration(FunctionName=name)["State"]
        if last == "Active":
            return
        time.sleep(5.0)
    raise AssertionError(f"function {name} Active not met within {timeout_s}s. Last: {last!r}")


def _create_bucket(ctx, kind="bucket"):
    """A bucket with the region constraint CreateBucket needs, plus its teardown."""
    s3 = ctx.client("s3")
    name = _xname(ctx, kind)
    kwargs = {"Bucket": name}
    # us-east-1 is CreateBucket's implicit default; it rejects an explicit LocationConstraint there.
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(_teardown(lambda: s3.delete_bucket(Bucket=name), "NoSuchBucket"))
    return name


def _notification_config(fn_arn):
    return {"LambdaFunctionConfigurations": [{
        "LambdaFunctionArn": fn_arn,
        "Events": ["s3:ObjectCreated:*"],
    }]}


def _configured_arns(s3, bucket):
    return [c["LambdaFunctionArn"] for c in
            s3.get_bucket_notification_configuration(Bucket=bucket).get(
                "LambdaFunctionConfigurations") or []]


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """S3 validates a bucket notification's Lambda destination against the function's resource
    policy, scoped by SourceArn to that one bucket: a permission granted for a different bucket
    does not authorize this one, even though the shared StatementId space still rejects a reused Sid.
    """
    lam = ctx.client("lambda")
    s3 = ctx.client("s3")

    role = _create_role(ctx, "lambda.amazonaws.com",
                        managed=("arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",))
    fn_name = _xname(ctx, "notif")
    created = _create_function(ctx, fn_name, role["arn"])
    fn_arn = created["FunctionArn"]
    _wait_active(ctx, fn_name)

    bucket_a = _create_bucket(ctx, "notif-a")
    bucket_b = _create_bucket(ctx, "notif-b")
    arn_a = f"arn:aws:s3:::{bucket_a}"
    arn_b = f"arn:aws:s3:::{bucket_b}"

    # Grant the invoke permission scoped to bucket A only.
    lam.add_permission(FunctionName=fn_name, StatementId="s3invoke-a",
                       Action="lambda:InvokeFunction", Principal="s3.amazonaws.com",
                       SourceArn=arn_a)

    # Positive control: bucket A's own notification configuration validates against the permission
    # scoped to its own ARN and is accepted.
    s3.put_bucket_notification_configuration(Bucket=bucket_a,
                                             NotificationConfiguration=_notification_config(fn_arn))
    assert _configured_arns(s3, bucket_a) == [fn_arn], (
        f"bucket A's notification configuration did not take; holds {_configured_arns(s3, bucket_a)!r}"
    )

    # Break exactly one thing: bucket B has no permission scoped to ITS OWN ARN. The function
    # already has an s3invoke permission — just not one that names bucket B — so S3's own
    # destination validation, not Lambda's, must be what rejects this.
    code, msg = _err(lambda: s3.put_bucket_notification_configuration(
        Bucket=bucket_b, NotificationConfiguration=_notification_config(fn_arn)))
    assert code == "InvalidArgument", (
        f"a notification naming a function with no permission scoped to THIS bucket was rejected "
        f"with {code!r}, expected 'InvalidArgument'"
    )
    assert msg == "Unable to validate the following destination configurations", (
        f"expected the exact destination-validation message, got {msg!r}"
    )

    # The effect is absent: bucket B holds no notification configuration.
    assert _configured_arns(s3, bucket_b) == [], (
        f"the rejected PutBucketNotificationConfiguration left bucket B holding "
        f"{_configured_arns(s3, bucket_b)!r}"
    )

    # The StatementId space is shared across buckets regardless: reusing "s3invoke-a" for bucket
    # B's ARN is rejected by Lambda's own conflict check, with the exact message, independent of
    # S3's destination validation.
    code2, msg2 = _err(lambda: lam.add_permission(
        FunctionName=fn_name, StatementId="s3invoke-a", Action="lambda:InvokeFunction",
        Principal="s3.amazonaws.com", SourceArn=arn_b))
    assert code2 == "ResourceConflictException", (
        f"reusing an existing StatementId for a different bucket's ARN raised {code2!r}, expected "
        f"'ResourceConflictException' — the Sid is the policy's primary key regardless of SourceArn"
    )
    assert msg2 == (
        "The statement id (s3invoke-a) provided already exists. Please provide a new statement id, "
        "or remove the existing statement."
    ), f"expected the exact ResourceConflictException message, got {msg2!r}"

    # Restore: grant a DISTINCT Sid scoped to bucket B's own ARN, and the identical notification
    # configuration call that was rejected above now succeeds.
    lam.add_permission(FunctionName=fn_name, StatementId="s3invoke-b",
                       Action="lambda:InvokeFunction", Principal="s3.amazonaws.com",
                       SourceArn=arn_b)
    s3.put_bucket_notification_configuration(Bucket=bucket_b,
                                             NotificationConfiguration=_notification_config(fn_arn))
    assert _configured_arns(s3, bucket_b) == [fn_arn], (
        f"bucket B's notification configuration did not take once its own SourceArn was granted; "
        f"holds {_configured_arns(s3, bucket_b)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
