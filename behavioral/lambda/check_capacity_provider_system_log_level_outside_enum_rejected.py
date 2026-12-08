"""capacity-provider-system-log-level-outside-enum-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "capacity-provider-system-log-level-outside-enum-rejected"
GROUP = "capacity-provider"
SERVICES = ["lambda"]

# ERROR is a valid application log level but not a system log level, so it is the nearest
# value outside DEBUG | INFO | WARN.
_BAD_LEVEL = "ERROR"
_EXPECTED_CODE = "ValidationException"
_EXPECTED_MESSAGE = (
    f"1 validation error detected: Value '{_BAD_LEVEL}' at 'telemetryConfig.loggingConfig.systemLogLevel' "
    "failed to satisfy constraint: Member must satisfy enum value set: [WARN, INFO, DEBUG]"
)

# The operator permissions Lambda needs to manage the provider's instances, written inline.
_OPERATOR_POLICY = {
    "Version": "2012-10-17",
    "Statement": [
        {"Effect": "Allow", "Action": ["ec2:RunInstances", "ec2:CreateTags", "ec2:AttachNetworkInterface"],
         "Resource": ["arn:aws:ec2:*:*:instance/*", "arn:aws:ec2:*:*:network-interface/*",
                      "arn:aws:ec2:*:*:volume/*"],
         "Condition": {"StringEquals": {"ec2:ManagedResourceOperator": "scaler.lambda.amazonaws.com"}}},
        {"Effect": "Allow", "Action": [
            "ec2:DescribeAvailabilityZones", "ec2:DescribeCapacityReservations", "ec2:DescribeInstances",
            "ec2:DescribeInstanceStatus", "ec2:DescribeInstanceTypeOfferings", "ec2:DescribeInstanceTypes",
            "ec2:DescribeSecurityGroups", "ec2:DescribeSubnets", "ec2:DescribeVpcEncryptionControls"],
         "Resource": "*"},
        {"Effect": "Allow", "Action": ["ec2:RunInstances", "ec2:CreateNetworkInterface"],
         "Resource": ["arn:aws:ec2:*:*:subnet/*", "arn:aws:ec2:*:*:security-group/*"]},
        {"Effect": "Allow", "Action": "ec2:RunInstances", "Resource": "arn:aws:ec2:*:*:image/*",
         "Condition": {"StringEquals": {"ec2:Owner": "amazon"}}},
        {"Effect": "Allow", "Action": "logs:CreateLogGroup", "Resource": "arn:aws:logs:*:*:log-group:*"},
        {"Effect": "Allow", "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
         "Resource": "arn:aws:logs:*:*:log-group:*:log-stream:*"},
    ],
}


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises too."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the call to be refused, it succeeded: {result!r}")


def _reap_log_group(logs, name: str, *, reads: int = 2, interval_s: float = 2.0,
                    budget_s: float = 60.0) -> None:
    """Delete log group ``name`` until ``reads`` consecutive reads find it absent."""
    deadline = time.monotonic() + budget_s
    absent = 0
    while absent < reads:
        groups = logs.describe_log_groups(logGroupNamePrefix=name)["logGroups"]
        if any(g["logGroupName"] == name for g in groups):
            absent = 0
            try:
                logs.delete_log_group(logGroupName=name)
            except ClientError as exc:
                if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                    raise
        else:
            absent += 1
        if absent < reads:
            if time.monotonic() > deadline:
                raise AssertionError(f"log group still present after {budget_s}s; {absent} clean reads")
            time.sleep(interval_s)


def _delete_provider(lam, name: str) -> None:
    """Delete the provider, waiting out a settling conflict, then wait until it reads not-found."""
    deadline = time.monotonic() + 240
    while True:
        try:
            lam.delete_capacity_provider(CapacityProviderName=name)
            break
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code == "ResourceNotFoundException":
                return
            if code != "ResourceConflictException" or time.monotonic() > deadline:
                raise
        time.sleep(2)
    while True:
        try:
            lam.get_capacity_provider(CapacityProviderName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if time.monotonic() > deadline:
            raise AssertionError("capacity provider still present 240 s after its delete")
        time.sleep(2)


def _log_level(provider: dict):
    return ((provider.get("TelemetryConfig") or {}).get("LoggingConfig") or {}).get("SystemLogLevel")


def _settled(lam, name: str) -> dict:
    deadline = time.monotonic() + 180
    while True:
        cp = lam.get_capacity_provider(CapacityProviderName=name)["CapacityProvider"]
        if cp["State"] in ("Active", "Failed"):
            assert cp["State"] == "Active", f"capacity provider settled {cp['State']!r}, expected Active"
            return cp
        if time.monotonic() > deadline:
            raise AssertionError(f"capacity provider still {cp['State']!r} after 180 s")
        time.sleep(2)


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A capacity provider's SystemLogLevel outside DEBUG, INFO and WARN is refused on create and on
    update, creating nothing and changing nothing, while WARN and DEBUG are accepted and read back.

    Reference: https://docs.aws.amazon.com/lambda/latest/api/API_CapacityProviderLoggingConfig.html
    """
    lam = ctx.client("lambda")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    logs = ctx.client("logs")
    base = ctx.unique_name("sim2real-cplog-")
    tag_spec = lambda kind: [{"ResourceType": kind, "Tags": [  # noqa: E731
        {"Key": "Name", "Value": base}, {"Key": "sim2real", "Value": CHECK}]}]

    vpc = ec2.create_vpc(CidrBlock="10.93.0.0/16", TagSpecifications=tag_spec("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_vpc(VpcId=vpc), "InvalidVpcID.NotFound"))
    subnet = ec2.create_subnet(VpcId=vpc, CidrBlock="10.93.1.0/24",
                               TagSpecifications=tag_spec("subnet"))["Subnet"]["SubnetId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_subnet(SubnetId=subnet), "InvalidSubnetID.NotFound"))
    sg = ec2.create_security_group(GroupName=base, Description="capacity provider log level check",
                                   VpcId=vpc, TagSpecifications=tag_spec("security-group"))["GroupId"]
    ctx.on_cleanup(_teardown(lambda: ec2.delete_security_group(GroupId=sg), "InvalidGroup.NotFound"))

    role = f"{base}-op"
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "lambda.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=role, PolicyName="operator", PolicyDocument=json.dumps(_OPERATOR_POLICY))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role, PolicyName="operator"),
                             "NoSuchEntity"))

    def _create(name: str, level: str):
        return lam.create_capacity_provider(
            CapacityProviderName=name,
            VpcConfig={"SubnetIds": [subnet], "SecurityGroupIds": [sg]},
            PermissionsConfig={"CapacityProviderOperatorRoleArn": role_arn},
            InstanceRequirements={"Architectures": ["x86_64"]},
            CapacityProviderScalingConfig={"MaxVCpuCount": 16},
            TelemetryConfig={"LoggingConfig": {"SystemLogLevel": level}},
            Tags={"sim2real": CHECK},
        )

    # Positive control: WARN, retried only while the new operator role is not yet visible.
    good = f"{base}-ok"
    ctx.on_cleanup(lambda: _reap_log_group(logs, f"/aws/lambda/capacity-provider/{good}"))
    for attempt in range(10):
        try:
            _create(good, "WARN")
            break
        except ClientError as exc:
            err = exc.response["Error"]
            propagating = err["Code"] == "InvalidParameterValueException" and "operator role" in err.get(
                "Message", "")
            if not propagating or attempt == 9:
                raise
            time.sleep(min(2 ** attempt, 10))
    ctx.on_cleanup(lambda: _delete_provider(lam, good))
    assert _log_level(_settled(lam, good)) == "WARN", "the WARN provider must read back SystemLogLevel WARN"

    bad = f"{base}-bad"
    code, msg = _refusal(lambda: _create(bad, _BAD_LEVEL))
    assert (code, msg) == (_EXPECTED_CODE, _EXPECTED_MESSAGE), (
        f"CreateCapacityProvider with SystemLogLevel {_BAD_LEVEL!r} answered {code!r} {msg!r}"
    )
    gone_code, _ = _refusal(lambda: lam.get_capacity_provider(CapacityProviderName=bad))
    assert gone_code == "ResourceNotFoundException", (
        f"the refused create must leave no provider behind, GetCapacityProvider answered {gone_code!r}"
    )

    code, msg = _refusal(lambda: lam.update_capacity_provider(
        CapacityProviderName=good, TelemetryConfig={"LoggingConfig": {"SystemLogLevel": _BAD_LEVEL}}))
    assert (code, msg) == (_EXPECTED_CODE, _EXPECTED_MESSAGE), (
        f"UpdateCapacityProvider with SystemLogLevel {_BAD_LEVEL!r} answered {code!r} {msg!r}"
    )
    assert _log_level(_settled(lam, good)) == "WARN", "the refused update must leave SystemLogLevel WARN"

    lam.update_capacity_provider(CapacityProviderName=good,
                                 TelemetryConfig={"LoggingConfig": {"SystemLogLevel": "DEBUG"}})
    deadline = time.monotonic() + 120
    while _log_level(level_now := _settled(lam, good)) != "DEBUG" and time.monotonic() < deadline:
        time.sleep(2)
    assert _log_level(level_now) == "DEBUG", (
        f"the legal update to DEBUG must read back DEBUG, got {_log_level(level_now)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
