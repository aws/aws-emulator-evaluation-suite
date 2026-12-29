"""create-container-fleet-without-pass-role-rejected."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-container-fleet-without-pass-role-rejected"
GROUP = "containers"
SERVICES = ["gamelift", "iam"]


def _teardown(undo, *not_found: str):
    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _doc(*statements: dict) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": list(statements)})


def _fleet_role_permissions() -> str:
    """What a container fleet's compute uses: its gamelift-* logs and its compute auth token."""
    logs = "arn:aws:logs:*:*:log-group:gamelift-*"
    return _doc(
        {"Effect": "Allow", "Action": "logs:CreateLogGroup", "Resource": logs},
        {"Effect": "Allow", "Resource": f"{logs}:log-stream:*",
         "Action": ["logs:CreateLogStream", "logs:PutLogEvents", "logs:PutRetentionPolicy"]},
        {"Effect": "Allow", "Action": "gamelift:GetComputeAuthToken",
         "Resource": "arn:aws:gamelift:*:*:containerfleet/*"},
    )


def _drop_role(iam, role: str) -> None:
    for policy in iam.list_role_policies(RoleName=role)["PolicyNames"]:
        iam.delete_role_policy(RoleName=role, PolicyName=policy)
    iam.delete_role(RoleName=role)


def _refusal(fn) -> tuple:
    """``(code, message)`` of the error ``fn`` raises; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, but the call succeeded: {result!r}")


def _until(ctx, cap: float) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return time.monotonic() + max(5.0, min(cap, left - 90.0))


def _settles(ctx, read, want, what: str) -> None:
    """Poll ``read()`` until it equals ``want``; a list read after a write may lag."""
    deadline = _until(ctx, 60.0)
    got = read()
    while got != want:
        assert time.monotonic() < deadline, f"{what}: expected {want!r}, read {got!r}"
        time.sleep(2)
        got = read()


def _stays(read, want, what: str, hold: float = 12.0) -> None:
    """Read ``read()`` across a ``hold``-second window; every read must equal ``want``."""
    end = time.monotonic() + hold
    while True:
        got = read()
        assert got == want, f"{what}: expected {want!r}, read {got!r}"
        if time.monotonic() >= end:
            return
        time.sleep(2)


def _fleets_using(gl, role_arn: str) -> list:
    pages = gl.get_paginator("list_container_fleets").paginate()
    return sorted(f["FleetId"] for p in pages for f in p["ContainerFleets"]
                  if f.get("FleetRoleArn") == role_arn)


def _fleet_status(gl, fleet_id: str):
    try:
        return gl.describe_container_fleet(FleetId=fleet_id)["ContainerFleet"]["Status"]
    except ClientError as exc:
        if exc.response["Error"]["Code"] == "NotFoundException":
            return None
        raise


def _retire(ctx, gl, role_arn: str) -> None:
    """Delete every container fleet that uses ``role_arn`` and wait until each is gone."""
    deadline = _until(ctx, 600.0)
    for fleet_id in _fleets_using(gl, role_arn):
        while _fleet_status(gl, fleet_id) in ("PENDING", "CREATING"):
            assert time.monotonic() < deadline, f"container fleet still {_fleet_status(gl, fleet_id)!r}"
            time.sleep(2)
        _teardown(lambda f=fleet_id: gl.delete_container_fleet(FleetId=f), "NotFoundException")()
        while _fleet_status(gl, fleet_id) is not None:
            assert time.monotonic() < deadline, "a deleted container fleet is still present"
            time.sleep(2)


def _session(ctx, sts, role_arn: str):
    for attempt in range(8):
        try:
            got = sts.assume_role(RoleArn=role_arn, RoleSessionName="fleets", DurationSeconds=900)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 7:
                raise
            time.sleep(min(2 ** attempt, 10))
    c = got["Credentials"]
    return got["AssumedRoleUser"]["Arn"], ctx.client("gamelift", creds={
        "aws_access_key_id": c["AccessKeyId"], "aws_secret_access_key": c["SecretAccessKey"],
        "aws_session_token": c["SessionToken"]})


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateContainerFleet from a caller without iam:PassRole on the fleet role is refused and
    creates no fleet; once the caller may pass the role to GameLift, the same request succeeds."""
    gl = ctx.client("gamelift")
    iam = ctx.client("iam")
    sts = ctx.client("sts")
    name = ctx.unique_name("sim2real-xsvc-glcf-")
    tag = [{"Key": "sim2real", "Value": name}]

    fleet_role = f"{name}-f"
    role = iam.create_role(
        RoleName=fleet_role, Tags=tag,
        AssumeRolePolicyDocument=_doc({"Effect": "Allow", "Action": "sts:AssumeRole",
                                       "Principal": {"Service": "gamelift.amazonaws.com"}}))["Role"]
    role_arn = role["Arn"]

    def _drop_fleet_role() -> None:
        left = _fleets_using(gl, role_arn)
        if left:
            raise AssertionError(f"{len(left)} container fleet(s) still use the role; role kept")
        _teardown(lambda: _drop_role(iam, fleet_role), "NoSuchEntity")()

    ctx.on_cleanup(_drop_fleet_role)
    iam.put_role_policy(RoleName=fleet_role, PolicyName="fleet-compute",
                        PolicyDocument=_fleet_role_permissions())

    caller_role = f"{name}-c"
    caller = iam.create_role(
        RoleName=caller_role, Tags=tag,
        AssumeRolePolicyDocument=_doc({"Effect": "Allow", "Action": "sts:AssumeRole",
                                       "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"}}))["Role"]
    ctx.on_cleanup(_teardown(lambda: _drop_role(iam, caller_role), "NoSuchEntity"))
    iam.put_role_policy(RoleName=caller_role, PolicyName="fleet-calls", PolicyDocument=_doc(
        {"Effect": "Allow", "Resource": "*",
         "Action": ["gamelift:CreateContainerFleet", "gamelift:DescribeContainerFleet",
                    "gamelift:ListContainerFleets", "gamelift:TagResource"]}))
    ctx.on_cleanup(lambda: _retire(ctx, gl, role_arn))

    caller_arn, as_caller = _session(ctx, sts, caller["Arn"])
    request = {"FleetRoleArn": role_arn, "Description": name, "BillingType": "ON_DEMAND",
               "Tags": tag}
    denied = ("AccessDeniedException",
              f"User: {caller_arn} is not authorized to perform: iam:PassRole on resource: "
              f"{role_arn} because no identity-based policy allows the iam:PassRole action")
    deadline = _until(ctx, 120.0)
    while True:  # until the caller's own GameLift grant is visible, IAM refuses that action first
        got = _refusal(lambda: as_caller.create_container_fleet(**request))
        if got == denied or got[0] != "AccessDeniedException" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert got == denied, f"no PassRole grant: expected {denied!r}, got {got!r}"
    _stays(lambda: _fleets_using(gl, role_arn), [], "fleets after the refused request")

    # Control: the same caller, now allowed to pass the role to GameLift, sends the same request.
    iam.put_role_policy(RoleName=caller_role, PolicyName="pass-fleet-role", PolicyDocument=_doc(
        {"Effect": "Allow", "Action": "iam:PassRole", "Resource": role_arn,
         "Condition": {"StringEquals": {"iam:PassedToService": "gamelift.amazonaws.com"}}}))
    deadline = _until(ctx, 180.0)
    while True:  # the new grant reaches GameLift after a propagation delay
        try:
            fleet = as_caller.create_container_fleet(**request)["ContainerFleet"]
            break
        except ClientError as exc:
            err = (exc.response["Error"]["Code"], exc.response["Error"]["Message"])
            if err != denied or time.monotonic() > deadline:
                raise
            time.sleep(2)
    fleet_id = fleet["FleetId"]
    assert fleet_id.startswith("containerfleet-"), f"fleet id {fleet_id!r}"
    deadline = _until(ctx, 300.0)
    status = _fleet_status(gl, fleet_id)
    while status in ("PENDING", "CREATING"):
        assert time.monotonic() < deadline, f"container fleet still {status!r} at the deadline"
        time.sleep(2)
        status = _fleet_status(gl, fleet_id)
    read = gl.describe_container_fleet(FleetId=fleet_id)["ContainerFleet"]
    seen = (read["Status"], read["FleetRoleArn"], read["Description"], read["BillingType"])
    assert seen == ("CREATED", role_arn, name, "ON_DEMAND"), f"DescribeContainerFleet {seen!r}"
    _settles(ctx, lambda: _fleets_using(gl, role_arn), [fleet_id], "ListContainerFleets")
    # The list now shows the control's write, so a fleet from the refused request would list too.
    _stays(lambda: _fleets_using(gl, role_arn), [fleet_id], "fleets beside the control")

    gl.delete_container_fleet(FleetId=fleet_id)
    deadline = _until(ctx, 600.0)
    while _fleet_status(gl, fleet_id) is not None:
        assert time.monotonic() < deadline, "the deleted container fleet still describes"
        time.sleep(2)
    got = _refusal(lambda: gl.describe_container_fleet(FleetId=fleet_id))
    gone = ("NotFoundException", f"Fleet {fleet_id} does not exist")
    assert got == gone, f"describe after delete: expected {gone!r}, got {got!r}"
    _settles(ctx, lambda: _fleets_using(gl, role_arn), [], "fleets after the delete")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
