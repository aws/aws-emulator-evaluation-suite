"""lambda-log-group-outlives-delete-function."""

from __future__ import annotations

import io
import json
import time
import zipfile


from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "lambda-log-group-outlives-delete-function"
GROUP = "log-routing"
SERVICES = ['ec2', 'lambda', 's3']


# ===== helpers =====

_XSVC_PREFIX = "sim2real-xsvc-"


def _tags_kv():
    return [{"Key": "sim2real", "Value": "streaming-and-iot"},
            {"Key": "sim2real:managed", "Value": "true"}]


def _xname(ctx, kind):
    """A unique, prefix-findable resource name: sim2real-xsvc-<kind>-<uuid>."""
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

    Raises when the call SUCCEEDS rather than returning a falsy sentinel: an emulator accepting
    input real AWS rejects is the strongest signal there is, and "" would disguise it as something
    that reads like a naming difference.
    """
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    raise AssertionError("the call succeeded; real AWS rejects it, so there is no error code")


def _absent_code(fn):
    """The error code fn() raises, or "<succeeded>" when it succeeds — for polling an absence."""
    try:
        fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"]
    return "<succeeded>"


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


#: An error code meaning the target is already gone. A teardown that finds nothing to do has
#: succeeded, and reporting it as a failure would make every check that deletes its own resources on the
#: happy path look like it leaked.
_ABSENT_CODES = ("NotFound", "NoSuchEntity", "NoSuchBucket", "ResourceNotFoundException")


def _swallow(fn, what):
    """Run a teardown step. A failure raises, so the runner records it in cleanup_detail.

    `ctx.on_cleanup` discards teardown exceptions unconditionally, so a delete that fails is
    otherwise invisible — the check passes and the resource bills.
    """
    try:
        fn()
    except ClientError as exc:
        code = exc.response["Error"]["Code"]
        if any(code.endswith(a) or code == a for a in _ABSENT_CODES):
            return
        teardown_code = exc.response.get("Error", {}).get("Code", "")
        if (
            not any(t in teardown_code for t in ("NotFound", "NoSuch", "NonExistent", "DoesNotExist"))
        ):
            raise RuntimeError(f"{what}: {exc}") from exc
    except Exception as exc:  # noqa: BLE001 - a teardown must not mask the verdict
        raise RuntimeError(f"{what}: {type(exc).__name__}: {exc}") from exc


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
            raise RuntimeError(f"enumerate policies on {name}: {exc}") from exc
        return
    for pol in attached:
        _swallow(lambda p=pol: iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"]),
                 f"detach {pol['PolicyArn']} from {name}")
    for pol_name in inline:
        _swallow(lambda n=pol_name: iam.delete_role_policy(RoleName=name, PolicyName=n),
                 f"delete inline {pol_name} on {name}")
    _swallow(lambda: iam.delete_role(RoleName=name), f"delete role {name}")


def _zip_source(source):
    """The Lambda deployment package, built in process.

    No asset and no layer: a CDK-synthesised function references Code.S3Bucket/S3Key in a
    bootstrap bucket that may not exist, and then fails with NoSuchKey.
    """
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lambda_function.py", source)
    return buf.getvalue()


def _create_function(ctx, name, role_arn, source, *, env=None, vpc=None, timeout=30):
    """create_function with the bounded retry a fresh role needs, plus its teardown.

    A new role is not immediately assumable by Lambda; CreateFunction fails InvalidParameterValue.
    """
    lam = ctx.client("lambda")
    kwargs = dict(FunctionName=name, Runtime="python3.12", Role=role_arn,
                  Handler="lambda_function.handler", Timeout=timeout,
                  Code={"ZipFile": _zip_source(source)}, Tags={"sim2real": "streaming-and-iot"})
    if env is not None:
        kwargs["Environment"] = {"Variables": env}
    if vpc is not None:
        kwargs["VpcConfig"] = vpc
    # Registered FIRST so LIFO runs it LAST: a stream buffered by an invocation that already
    # returned can be flushed after the delete and recreate the group.
    ctx.on_cleanup(lambda: _reap_log_group(ctx, f"/aws/lambda/{name}", raise_on_leak=True))
    ctx.on_cleanup(lambda: _swallow(lambda: lam.delete_function(FunctionName=name),
                                    f"delete function {name}"))
    created, _tries = _retry_client_error(
        lambda: lam.create_function(**kwargs),
        codes=("InvalidParameterValueException",), timeout_s=180.0,
        description=f"create_function {name} (role assumable by Lambda)")
    return created


def _wait_active(ctx, name, timeout_s=300.0):
    """Poll until the function reports Active. A VPC attachment is the slow case."""
    return _poll_until(
        lambda: ctx.client("lambda").get_function_configuration(FunctionName=name)["State"],
        lambda s: s == "Active", timeout_s=timeout_s, interval_s=5.0,
        description=f"function {name} Active")


_SRC = ("def handler(event, context):\n"
        "    print('sim2real carve invocation')\n"
        "    return {'ok': True}\n")

#: Lambda creates the log group asynchronously on first invocation, sometimes only after
#: `delete_function`. 300s is a deadline, not a wait.
_LOG_GROUP_DEADLINE_S = 300.0


@tags("axis:happy-path", "concern:representation", "plane:control")
def run(ctx) -> None:
    """The /aws/lambda/<fn> log group created by an invocation survives delete_function, and needs a
    bounded reap loop to stay gone.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/monitoring-cloudwatchlogs.html
    """
    lam, logs = ctx.client("lambda"), ctx.client("logs")
    role = _create_role(
        ctx, "lambda.amazonaws.com", kind="npt-logrole",
        managed=("arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",))
    name = _xname(ctx, "npt-logfn")
    group = f"/aws/lambda/{name}"

    created = _create_function(ctx, name, role["arn"], _SRC)
    assert created["LoggingConfig"]["LogGroup"] == group, (
        f"the function's LoggingConfig names log group {created['LoggingConfig'].get('LogGroup')!r},"
        f" expected the conventional {group!r} — this is the value that decides where output lands"
    )
    assert created["LoggingConfig"]["LogFormat"] == "Text", (
        f"LogFormat reads {created['LoggingConfig'].get('LogFormat')!r}; nothing set it, so the "
        f"'Text' default must be applied rather than absent"
    )
    _wait_active(ctx, name)

    resp = lam.invoke(FunctionName=name, Payload=json.dumps({"probe": 1}).encode())
    # An invocation that RAISED still returns HTTP 200; FunctionError is the only signal.
    assert resp.get("FunctionError") is None, (
        f"the probe invocation failed: {resp.get('FunctionError')!r} "
        f"{resp['Payload'].read().decode()!r}"
    )

    def _present():
        return [g["logGroupName"] for g in logs.describe_log_groups(
            logGroupNamePrefix=group).get("logGroups") or []]

    appeared = _poll_until(_present, lambda gs: group in gs,
                           timeout_s=_LOG_GROUP_DEADLINE_S, interval_s=5.0,
                           description=f"log group {group} created by the first invocation")
    assert group in appeared, (
        f"the first invocation must create {group!r}; describe_log_groups reported {appeared!r}"
    )

    lam.delete_function(FunctionName=name)
    gone = _poll_until(lambda: _absent_code(lambda: lam.get_function(FunctionName=name)),
                       lambda c: c == "ResourceNotFoundException", timeout_s=120.0, interval_s=3.0,
                       description=f"function {name} deleted")
    assert gone == "ResourceNotFoundException", (
        f"the function still resolves after delete_function (got {gone!r})"
    )
    # THE claim: the log group outlives its function. `delete_function` is not a log teardown.
    survivors = _present()
    assert group in survivors, (
        f"{group!r} must survive delete_function — the log group is owned by CloudWatch Logs, not "
        f"by the function, and a target that removes it makes every real cleanup script look "
        f"correct while the account fills with orphaned groups. describe_log_groups reported "
        f"{survivors!r}"
    )
    # And the teardown guarantee: convergence under a bounded reap loop, not a single delete.
    assert _reap_log_group(ctx, group) is True, (
        f"{group!r} kept reappearing after repeated delete_log_group calls; a buffered stream can "
        f"recreate it, so one delete is a round and not a teardown"
    )


def _reap_log_group(ctx, name, rounds=4, window_s=20.0, *, raise_on_leak=False):
    """Delete a Lambda log group until it stays gone; True once a window passes with no return.

    Bounded, so endless recreation reports a leak (raises with ``raise_on_leak``), never hangs; a
    failed delete raises.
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
            return True
    if raise_on_leak:
        raise RuntimeError(f"log group {name} kept reappearing after {rounds} deletes")
    return False


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
