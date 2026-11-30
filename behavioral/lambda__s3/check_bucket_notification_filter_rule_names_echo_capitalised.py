"""bucket-notification-filter-rule-names-echo-capitalised."""

from __future__ import annotations

import io
import json
import time
import zipfile


from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "bucket-notification-filter-rule-names-echo-capitalised"
GROUP = "representation"
SERVICES = ['lambda', 's3']


_XSVC_PREFIX = "sim2real-xsvc-"


def _tags_kv():
    return [{"Key": "sim2real", "Value": CHECK},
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


def _err_code(fn):
    """The AWS error code fn() raises.

    Raises when the call SUCCEEDS rather than returning a falsy sentinel.
    """
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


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


def _teardown(undo, *not_found):
    """Run undo(); return on its own not-found codes, raise everything else.

    The runner records a raised teardown exception in `cleanup_detail` and never records an
    oracle for it, so a failed delete must surface this way rather than as a swallowed print.
    """

    def run_undo():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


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
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            return
        raise
    for pol in attached:
        _teardown(lambda p=pol: iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"]),
                  "NoSuchEntity")()
    for pol_name in inline:
        _teardown(lambda n=pol_name: iam.delete_role_policy(RoleName=name, PolicyName=n),
                  "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()


def _zip_source(source):
    """The Lambda deployment package, built in process with no external asset or layer."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lambda_function.py", source)
    return buf.getvalue()


def _create_function(ctx, name, role_arn, source, *, env=None, vpc=None, timeout=30):
    """create_function with the bounded retry a fresh role needs, plus its teardown.

    A role is not immediately assumable by Lambda, and CreateFunction then fails
    InvalidParameterValueException "The role defined for the function cannot be assumed by Lambda"
    until the trust relationship propagates.
    """
    lam = ctx.client("lambda")
    kwargs = dict(FunctionName=name, Runtime="python3.12", Role=role_arn,
                  Handler="lambda_function.handler", Timeout=timeout,
                  Code={"ZipFile": _zip_source(source)}, Tags={"sim2real": CHECK})
    if env is not None:
        kwargs["Environment"] = {"Variables": env}
    if vpc is not None:
        kwargs["VpcConfig"] = vpc
    # The log group is reaped in its OWN cleanup, registered FIRST so LIFO pops it LAST — after the
    # function is gone, because a stream buffered by an invocation that already returned can be
    # flushed after the delete and RECREATE the group. `delete_function` never removes it.
    ctx.on_cleanup(lambda: _reap_log_group(ctx, f"/aws/lambda/{name}"))
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))
    created, _tries = _retry_client_error(
        lambda: lam.create_function(**kwargs),
        codes=("InvalidParameterValueException",), timeout_s=180.0,
        description=f"create_function {name} (role assumable by Lambda)")
    return created


def _reap_log_group(ctx, name, rounds=3, window_s=12.0):
    """Delete a Lambda log group until ``rounds`` deletes each see no reappearance.

    Raises if it is still coming back after the budget, rather than pretending convergence.
    """
    logs = ctx.client("logs")
    for _ in range(rounds):
        _teardown(lambda: logs.delete_log_group(logGroupName=name),
                  "ResourceNotFoundException")()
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
    return _poll_until(
        lambda: ctx.client("lambda").get_function_configuration(FunctionName=name)["State"],
        lambda s: s == "Active", timeout_s=timeout_s, interval_s=5.0,
        description=f"function {name} Active")


def _create_bucket(ctx, kind="bucket"):
    """A bucket with the region constraint S3 requires outside us-east-1, plus its teardown."""
    s3 = ctx.client("s3")
    name = _xname(ctx, kind)
    kwargs = {"Bucket": name}
    if ctx.region != "us-east-1":
        kwargs["CreateBucketConfiguration"] = {"LocationConstraint": ctx.region}
    s3.create_bucket(**kwargs)
    ctx.on_cleanup(lambda: _empty_and_delete_bucket(ctx, name))
    return name


def _empty_and_delete_bucket(ctx, bucket):
    """Empty then delete. NoSuchBucket means the bucket is already gone, not a failure."""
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


#: The notification destination only has to exist and accept the invocation; its body is never
#: exercised by this check, so it does the minimum that satisfies Lambda's package requirements.
_HANDLER_SRC = "def handler(event, context):\n    return {\"ok\": True}\n"


def _pipeline(ctx, bucket):
    """The notification destination: a Lambda function and its invoke role. Returns {name, arn}."""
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


@tags("axis:happy-path", "concern:eventing", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Filter rule Names sent lowercase come back capitalised by GetBucketNotificationConfiguration,
    the capitalised and lowercase spellings converge on the same stored filter, and S3 mints a fresh
    Id each time PutBucketNotificationConfiguration replaces the configuration.
    """
    s3 = ctx.client("s3")
    bucket = _create_bucket(ctx, "etl")
    pipe = _pipeline(ctx, bucket)
    ctx.client("lambda").add_permission(
        FunctionName=pipe["name"], StatementId="s3invoke", Action="lambda:InvokeFunction",
        Principal="s3.amazonaws.com", SourceArn=f"arn:aws:s3:::{bucket}")

    def _put(rules):
        # MEASURED: S3's destination validation reads the Lambda resource policy and is eventually
        # consistent — the identical call failed InvalidArgument seconds after add_permission
        # returned and succeeded on the first try minutes later. So this is a bounded retry, not a
        # sleep, and its deadline is the assertion.
        return _retry_client_error(
            lambda: s3.put_bucket_notification_configuration(
                Bucket=bucket, NotificationConfiguration={"LambdaFunctionConfigurations": [{
                    "LambdaFunctionArn": pipe["arn"], "Events": ["s3:ObjectCreated:*"],
                    "Filter": {"Key": {"FilterRules": rules}}}]}),
            codes=("InvalidArgument",), timeout_s=180.0,
            description="put_bucket_notification_configuration accepted the Lambda destination")

    _lower, tries = _put([{"Name": "prefix", "Value": "raw/"}, {"Name": "suffix", "Value": ".csv"}])
    print(f"  [validation] the destination validated on try {tries}", flush=True)
    got = s3.get_bucket_notification_configuration(Bucket=bucket)["LambdaFunctionConfigurations"]
    assert len(got) == 1, f"expected exactly one LambdaFunctionConfiguration, got {got!r}"
    names = [r["Name"] for r in got[0]["Filter"]["Key"]["FilterRules"]]
    assert names == ["Prefix", "Suffix"], (
        f"lowercase rule names were sent and S3 reports {names!r}; real S3 CAPITALISES them, which "
        f"is why a caller must lowercase before comparing. A target that echoes the case it "
        f"was given makes every name-matching caller behave differently"
    )
    values = {r["Name"]: r["Value"] for r in got[0]["Filter"]["Key"]["FilterRules"]}
    assert values == {"Prefix": "raw/", "Suffix": ".csv"}, (
        f"the stored rule VALUES are {values!r}, expected the ones sent — the names are normalised, "
        f"the values are not"
    )
    lower_id = got[0]["Id"]
    assert lower_id, (
        f"no Id was supplied, so S3 must mint one; the configuration reads {got[0]!r}"
    )
    assert "prefix" not in [r["Name"] for r in got[0]["Filter"]["Key"]["FilterRules"]], (
        f"the lowercase spelling must not survive alongside the capitalised one: {got[0]!r}"
    )

    # The same configuration sent CAPITALISED stores identically, so the two spellings are one
    # object and not two — but the minted Id is fresh, because a put replaces the configuration.
    _cap, _t = _put([{"Name": "Prefix", "Value": "raw/"}, {"Name": "Suffix", "Value": ".csv"}])
    after = s3.get_bucket_notification_configuration(Bucket=bucket)["LambdaFunctionConfigurations"]
    assert len(after) == 1, f"expected one configuration after the second put, got {after!r}"
    assert after[0]["Filter"] == got[0]["Filter"], (
        f"the two case spellings must converge on the same stored filter; lowercase gave "
        f"{got[0]['Filter']!r} and capitalised gave {after[0]['Filter']!r}"
    )
    assert after[0]["Events"] == ["s3:ObjectCreated:*"], (
        f"the event list reads {after[0]['Events']!r}, expected exactly what was sent"
    )
    assert after[0]["Id"] != lower_id, (
        f"PutBucketNotificationConfiguration REPLACES the configuration, so the second put mints a "
        f"new Id; both puts reported {lower_id!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
