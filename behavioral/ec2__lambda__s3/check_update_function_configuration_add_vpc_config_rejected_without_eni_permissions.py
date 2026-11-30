"""update-function-configuration-add-vpc-config-rejected-without-eni-permissions."""

from __future__ import annotations

import io
import json
import time
import zipfile


from botocore.exceptions import ClientError

from behavioral_harness import tags


CHECK = "update-function-configuration-add-vpc-config-rejected-without-eni-permissions"
GROUP = "permission-chain"
SERVICES = ['ec2', 'lambda', 's3']


_XSVC_PREFIX = "sim2real-xsvc-"

_VPC_ACCESS_POLICY = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"

#: The exact message Lambda returns when the execution role cannot call ec2:CreateNetworkInterface.
_ENI_MSG = ("The provided execution role does not have permissions to call "
            "CreateNetworkInterface on EC2")


def _tags_kv():
    return [{"Key": "sim2real", "Value": "streaming-and-iot"},
            {"Key": "sim2real:managed", "Value": "true"}]


def _xname(ctx, kind):
    """A unique, tagged-for-cleanup resource name: sim2real-xsvc-<kind>-<uuid>."""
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


def _err(fn):
    """The (code, message) of the ClientError fn() raises.

    Raises when the call SUCCEEDS rather than returning a falsy sentinel: an emulator accepting
    input real AWS rejects is the strongest signal there is.
    """
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call succeeded; real AWS rejects it: {resp!r}")


def _retry_client_error(fn, *, codes, timeout_s=180.0, interval_s=5.0, description="call"):
    """Call fn() until it stops raising one of *codes*, with a bounded deadline.

    A propagation window, never a bare sleep: a freshly created role is not immediately assumable
    by Lambda, and a freshly attached managed policy is not immediately visible to Lambda's own
    permission check.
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
    """A cleanup where a failed delete raises; only *not_found* codes mean it is already gone."""

    def run_undo():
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
    ctx.on_cleanup(lambda: _delete_role(ctx, name))
    for pol in managed:
        iam.attach_role_policy(RoleName=name, PolicyArn=pol)
    return {"name": name, "arn": arn}


def _delete_role(ctx, name):
    """Detach every attached policy, then drop the role — IAM refuses otherwise."""
    iam = ctx.client("iam")
    try:
        attached = iam.list_attached_role_policies(RoleName=name)["AttachedPolicies"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NoSuchEntity":
            return
        raise
    for pol in attached:
        _teardown(lambda p=pol: iam.detach_role_policy(RoleName=name, PolicyArn=p["PolicyArn"]),
                  "NoSuchEntity")()
    _teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity")()


def _zip_source(source):
    """The Lambda deployment package, built in process.

    No asset and no layer: a CDK-synthesised function would reference Code.S3Bucket/S3Key in a
    bootstrap bucket that does not exist in this account, and the reference fails on real AWS with
    a NoSuchKey that reads like a fidelity gap.
    """
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lambda_function.py", source)
    return buf.getvalue()


_SRC = "def handler(event, context):\n    return {'ok': True}\n"


@tags("axis:rejection", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """UpdateFunctionConfiguration attaching a VPC is rejected InvalidParameterValueException when
    the role lacks ec2:CreateNetworkInterface, leaving the function's own configuration unchanged;
    attaching AWSLambdaVPCAccessExecutionRole then lets the identical call succeed and attach.

    Reference: https://docs.aws.amazon.com/lambda/latest/dg/configuration-vpc.html
    """
    lam = ctx.client("lambda")
    iam = ctx.client("iam")
    net = ctx.network()
    vpc_config = {"SubnetIds": [net.subnet_ids[0]],
                  "SecurityGroupIds": [net.security_group_id]}

    # BasicExecutionRole grants logs, not ec2:CreateNetworkInterface. That single missing statement
    # is the whole defect: everything else about the role is correct.
    role = _create_role(
        ctx, "lambda.amazonaws.com", kind="npt-noeni",
        managed=("arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole",))

    name = _xname(ctx, "npt-vpcfn")
    ctx.on_cleanup(_teardown(lambda: lam.delete_function(FunctionName=name),
                             "ResourceNotFoundException"))

    def _attempt_create():
        return lam.create_function(
            FunctionName=name, Runtime="python3.12", Role=role["arn"],
            Handler="lambda_function.handler", Timeout=15,
            Code={"ZipFile": _zip_source(_SRC)})

    # Positive baseline: the function is created with no VpcConfig at all, so only the role's
    # assumability window — never the missing EC2 permission, which this call cannot trip — can
    # make it fail.
    created, _tries = _retry_client_error(
        _attempt_create, codes=("InvalidParameterValueException",), timeout_s=180.0,
        description=f"baseline function {name} created")
    assert created["FunctionName"] == name, (
        f"the baseline create returned {created.get('FunctionName')!r}, expected {name!r}"
    )
    assert created.get("VpcConfig") is None, (
        f"a function created with no VpcConfig must report none; it reported "
        f"{created.get('VpcConfig')!r}"
    )
    baseline = _poll_until(
        lambda: lam.get_function_configuration(FunctionName=name),
        lambda c: c.get("State") in ("Active", "Failed"), timeout_s=120.0, interval_s=5.0,
        description=f"function {name} leaving Pending")
    assert baseline["State"] == "Active", (
        f"the baseline function must reach Active before the VPC attach is attempted; got "
        f"State={baseline['State']!r} reason={baseline.get('StateReason')!r}"
    )

    # Break exactly one thing: ask the already-Active function to attach to the VPC while its role
    # still lacks ec2:CreateNetworkInterface.
    def _attempt_update():
        return lam.update_function_configuration(FunctionName=name, VpcConfig=vpc_config)

    code, message = _err(_attempt_update)
    assert code == "InvalidParameterValueException", (
        f"UpdateFunctionConfiguration attaching a VPC must be rejected InvalidParameterValueException "
        f"when the role lacks ec2:CreateNetworkInterface, got {code!r}"
    )
    assert message == _ENI_MSG, (
        f"the rejection must name the missing EC2 permission exactly; message was {message!r}, "
        f"expected {_ENI_MSG!r}"
    )

    # The effect is absent: the rejected update must not have touched the function at all, via an
    # independent read on a different operation than the one that was rejected.
    after_reject = lam.get_function_configuration(FunctionName=name)
    assert not (after_reject.get("VpcConfig") or {}).get("SubnetIds"), (
        f"a rejected VPC attach must leave the function with no VpcConfig; got "
        f"VpcConfig={after_reject.get('VpcConfig')!r}"
    )
    assert after_reject["State"] == "Active", (
        f"a rejected VPC attach must not disturb the function's own State; got "
        f"State={after_reject['State']!r} reason={after_reject.get('StateReason')!r}"
    )

    # Restore: repair exactly the one broken thing, on the same role, and replay the identical call.
    iam.attach_role_policy(RoleName=role["name"], PolicyArn=_VPC_ACCESS_POLICY)
    _retry_client_error(
        _attempt_update, codes=("InvalidParameterValueException",), timeout_s=180.0,
        description=f"identical VPC attach on {name} after attaching the VPC-access policy")

    settled = _poll_until(
        lambda: lam.get_function_configuration(FunctionName=name),
        lambda c: c.get("State") in ("Active", "Failed")
                  and c.get("LastUpdateStatus") in ("Successful", "Failed"),
        timeout_s=420.0, interval_s=10.0,
        description=f"function {name} settling after the repaired VPC attach")
    assert settled["State"] == "Active" and settled["LastUpdateStatus"] == "Successful", (
        f"with ec2:CreateNetworkInterface granted, the identical VPC attach must settle Active/"
        f"Successful; got State={settled['State']!r} LastUpdateStatus={settled['LastUpdateStatus']!r} "
        f"reason={settled.get('LastUpdateStatusReason')!r}"
    )
    assert (settled.get("VpcConfig") or {}).get("SubnetIds") == [net.subnet_ids[0]], (
        f"the repaired function must report the attached subnet; VpcConfig="
        f"{settled.get('VpcConfig')!r}"
    )

    # Independent read on yet another operation: the live function, not the config poll, agrees.
    live = lam.get_function(FunctionName=name)["Configuration"]
    assert (live.get("VpcConfig") or {}).get("SubnetIds") == [net.subnet_ids[0]], (
        f"GetFunction must agree the function is VPC-attached; VpcConfig={live.get('VpcConfig')!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
