"""invoke-capacity-provider-function-latest-qualifier-rejected."""
from __future__ import annotations

import io
import json
import time
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "invoke-capacity-provider-function-latest-qualifier-rejected"
GROUP = "invoke"
SERVICES = ["lambda"]

_SOURCE = "def handler(event, context):\n    return {'echo': event.get('marker')}\n"
_LATEST_REFUSED = (
    "Functions configured with capacity provider configuration can't be invoked with $LATEST "
    "qualifier. To invoke this function, specify a published version qualifier or "
    "$LATEST.PUBLISHED."
)
_OPERATOR_POLICY = "AWSLambdaManagedEC2ResourceOperator"


_INLINE_DOCUMENTS = {
    "AWSLambdaManagedEC2ResourceOperator": {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Action": [
                    "ec2:RunInstances",
                    "ec2:CreateTags",
                    "ec2:AttachNetworkInterface"
                ],
                "Resource": [
                    "arn:aws:ec2:*:*:instance/*",
                    "arn:aws:ec2:*:*:network-interface/*",
                    "arn:aws:ec2:*:*:volume/*"
                ],
                "Condition": {
                    "StringEquals": {
                        "ec2:ManagedResourceOperator": "scaler.lambda.amazonaws.com"
                    }
                }
            },
            {
                "Effect": "Allow",
                "Action": [
                    "ec2:DescribeAvailabilityZones",
                    "ec2:DescribeCapacityReservations",
                    "ec2:DescribeInstances",
                    "ec2:DescribeInstanceStatus",
                    "ec2:DescribeInstanceTypeOfferings",
                    "ec2:DescribeInstanceTypes",
                    "ec2:DescribeSecurityGroups",
                    "ec2:DescribeSubnets",
                    "ec2:DescribeVpcEncryptionControls"
                ],
                "Resource": "*"
            },
            {
                "Effect": "Allow",
                "Action": [
                    "ec2:RunInstances",
                    "ec2:CreateNetworkInterface"
                ],
                "Resource": [
                    "arn:aws:ec2:*:*:subnet/*",
                    "arn:aws:ec2:*:*:security-group/*"
                ]
            },
            {
                "Effect": "Allow",
                "Action": [
                    "ec2:RunInstances"
                ],
                "Resource": [
                    "arn:aws:ec2:*:*:image/*"
                ],
                "Condition": {
                    "StringEquals": {
                        "ec2:Owner": "amazon"
                    }
                }
            },
            {
                "Effect": "Allow",
                "Action": [
                    "logs:CreateLogGroup"
                ],
                "Resource": "arn:aws:logs:*:*:log-group:*"
            },
            {
                "Effect": "Allow",
                "Action": [
                    "logs:CreateLogStream",
                    "logs:PutLogEvents"
                ],
                "Resource": "arn:aws:logs:*:*:log-group:*:log-stream:*"
            }
        ]
    }
}


def _inline_document(ctx, name: str) -> str:
    """The statements of the AWS-managed policy `name`, as an inline policy document."""
    partition = "aws-cn" if ctx.region.startswith("cn-") else "aws-us-gov" if ctx.region.startswith("us-gov-") else "aws"
    return json.dumps(_INLINE_DOCUMENTS[name]).replace("arn:aws:", f"arn:{partition}:")


def _package() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("main.py", _SOURCE)
    return buf.getvalue()


def _wait_s(ctx, cap_s: float) -> float:
    left = ctx.time_left()
    return cap_s if left is None else max(1.0, min(cap_s, left - 10.0))


def _refusal(fn) -> tuple:
    """(code, message) of the ClientError ``fn`` raises; a success raises AssertionError."""
    try:
        got = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"the call was expected to be refused but returned {got!r}")


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _until_gone(read, what: str, budget_s: float) -> None:
    """Poll ``read`` until it raises ResourceNotFoundException; raise if it never does."""
    deadline = time.monotonic() + budget_s
    while True:
        try:
            read()
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError(f"{what} still readable after {budget_s:.0f}s of waiting for its delete")
        time.sleep(2)


def _reap_log_group(logs, name: str, budget_s: float = 60.0) -> None:
    deadline = time.monotonic() + budget_s
    clean = 0
    while clean < 3:
        found = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in found):
            clean = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            clean += 1
        if clean < 3:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group {name} kept reappearing for {budget_s:.0f}s")
            time.sleep(2)


def _role(ctx, iam, label: str, policy: str | None) -> str:
    name = ctx.unique_name(f"sim2real-latestq-{label}-")
    trust = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"},
                       "Action": "sts:AssumeRole"}],
    }
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    if policy:
        iam.put_role_policy(RoleName=name, PolicyName=policy,
                            PolicyDocument=_inline_document(ctx, policy))
        ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=name, PolicyName=policy),
                                 "NoSuchEntity"))
    return arn


def _retry_role_propagation(call):
    """CreateX refuses a just-created role with InvalidParameterValueException until IAM settles."""
    for attempt in range(10):
        try:
            return call()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "InvalidParameterValueException" or attempt == 9:
                raise
            time.sleep(min(2 * (attempt + 1), 8))
    raise AssertionError("unreachable")


def _function(ctx, lam, logs, role_arn: str, extra: dict) -> str:
    name = ctx.unique_name("sim2real-latestq-fn-")
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/{name}"))
    _retry_role_propagation(lambda: lam.create_function(
        FunctionName=name, Runtime="python3.13", Role=role_arn, Handler="main.handler",
        Code={"ZipFile": _package()}, MemorySize=2048, Tags={"sim2real": CHECK}, **extra))

    def drop() -> None:
        _teardown(lambda: lam.delete_function(FunctionName=name), "ResourceNotFoundException")()
        _until_gone(lambda: lam.get_function(FunctionName=name), f"function {name}", 180)

    ctx.on_cleanup(drop)
    return name


def _settled(ctx, lam, name: str) -> dict:
    deadline = time.monotonic() + _wait_s(ctx, 180)
    while True:
        cfg = lam.get_function_configuration(FunctionName=name)
        if cfg.get("State") != "Pending" and cfg.get("LastUpdateStatus") != "InProgress":
            return cfg
        if time.monotonic() > deadline:
            raise AssertionError(f"function {name} still settling: State={cfg.get('State')!r}")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "dp:api", "plane:data")
def run(ctx) -> None:
    """Invoking a capacity-provider function at the $LATEST qualifier is refused with
    InvalidParameterValueException, though $LATEST stays readable and a standard twin runs it.
    """
    iam = ctx.client("iam")
    ec2 = ctx.client("ec2")
    lam = ctx.client("lambda")
    logs = ctx.client("logs")
    tag_spec = [{"Key": "sim2real", "Value": CHECK}]

    operator_arn = _role(ctx, iam, "op", _OPERATOR_POLICY)
    exec_arn = _role(ctx, iam, "ex", None)

    vpc_id = ec2.create_vpc(CidrBlock="10.74.0.0/24", TagSpecifications=[
        {"ResourceType": "vpc", "Tags": tag_spec}])["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc_id), "InvalidVpcID.NotFound"))
    subnet_id = ec2.create_subnet(VpcId=vpc_id, CidrBlock="10.74.0.0/26", TagSpecifications=[
        {"ResourceType": "subnet", "Tags": tag_spec}])["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet_id),
                             "InvalidSubnetID.NotFound"))
    sg_id = ec2.create_security_group(
        VpcId=vpc_id, GroupName=ctx.unique_name("sim2real-latestq-sg-"),
        Description="sim2real capacity provider qualifier rules",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": tag_spec}])["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg_id),
                             "InvalidGroup.NotFound"))

    provider = ctx.unique_name("sim2real-latestq-cp-")
    provider_arn = _retry_role_propagation(lambda: lam.create_capacity_provider(
        CapacityProviderName=provider,
        VpcConfig={"SubnetIds": [subnet_id], "SecurityGroupIds": [sg_id]},
        PermissionsConfig={"CapacityProviderOperatorRoleArn": operator_arn},
        InstanceRequirements={"Architectures": ["x86_64"]},
        Tags={"sim2real": CHECK},
    ))["CapacityProvider"]["CapacityProviderArn"]

    def drop_provider() -> None:
        _teardown(lambda: lam.delete_capacity_provider(CapacityProviderName=provider),
                  "ResourceNotFoundException")()
        _until_gone(lambda: lam.get_capacity_provider(CapacityProviderName=provider),
                    f"capacity provider {provider}", 300)

    ctx.on_cleanup(drop_provider)
    deadline = time.monotonic() + _wait_s(ctx, 300)
    while True:
        state = lam.get_capacity_provider(CapacityProviderName=provider)["CapacityProvider"]["State"]
        if state == "Active":
            break
        assert state != "Failed", f"capacity provider reached {state!r} instead of Active"
        if time.monotonic() > deadline:
            raise AssertionError(f"capacity provider still {state!r}, never Active")
        time.sleep(2)

    standard = _function(ctx, lam, logs, exec_arn, {})
    managed = _function(ctx, lam, logs, exec_arn, {"CapacityProviderConfig": {
        "LambdaManagedInstancesCapacityProviderConfig": {"CapacityProviderArn": provider_arn}}})
    _settled(ctx, lam, standard)

    body = json.dumps({"marker": provider}).encode()
    ok = lam.invoke(FunctionName=standard, Qualifier="$LATEST", Payload=body)
    ok_body = json.loads(ok["Payload"].read())
    assert ok["StatusCode"] == 200 and "FunctionError" not in ok, (
        f"the standard twin's $LATEST invoke failed: {ok['StatusCode']!r} {ok.get('FunctionError')!r}"
    )
    assert ok["ExecutedVersion"] == "$LATEST", f"the twin ran version {ok['ExecutedVersion']!r}"
    assert ok_body == {"echo": provider}, f"the standard twin returned {ok_body!r}"

    managed_cfg = _settled(ctx, lam, managed)
    assert managed_cfg["Version"] == "$LATEST", f"unqualified read named {managed_cfg['Version']!r}"

    by_qualifier = _refusal(lambda: lam.invoke(FunctionName=managed, Qualifier="$LATEST",
                                               Payload=body))
    assert by_qualifier == ("InvalidParameterValueException", _LATEST_REFUSED), (
        f"Invoke with Qualifier=$LATEST on a capacity-provider function answered {by_qualifier!r}"
    )
    by_name = _refusal(lambda: lam.invoke_with_response_stream(FunctionName=f"{managed}:$LATEST",
                                                               Payload=body))
    assert by_name == ("InvalidParameterValueException", _LATEST_REFUSED), (
        f"a streamed invoke of name:$LATEST on a capacity-provider function answered {by_name!r}"
    )

    read = lam.get_function_configuration(FunctionName=managed, Qualifier="$LATEST")
    assert read["Version"] == "$LATEST" and read["FunctionName"] == managed, (
        f"$LATEST stays readable on the function, but the read named "
        f"{read.get('FunctionName')!r} version {read.get('Version')!r}"
    )
    assert read["CapacityProviderConfig"]["LambdaManagedInstancesCapacityProviderConfig"][
        "CapacityProviderArn"] == provider_arn, (
        f"$LATEST reads capacity provider config {read.get('CapacityProviderConfig')!r}"
    )
    versions = [v["Version"] for page in lam.get_paginator("list_versions_by_function").paginate(
        FunctionName=managed) for v in page["Versions"]]
    assert versions == ["$LATEST"], f"the refused invokes left versions {versions!r}, expected only $LATEST"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
