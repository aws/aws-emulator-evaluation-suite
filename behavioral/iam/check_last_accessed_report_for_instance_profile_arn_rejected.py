"""last-accessed-report-for-instance-profile-arn-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "last-accessed-report-for-instance-profile-arn-rejected"
GROUP = "access-advisor"
SERVICES = ["iam"]

_TRUST = json.dumps({
    "Version": "2012-10-17",
    "Statement": [{"Effect": "Allow", "Principal": {"Service": "ec2.amazonaws.com"},
                   "Action": "sts:AssumeRole"}],
})


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that raises unless the resource is already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the error ``fn`` raises; a success raises, quoting the answer."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"expected the request to be refused, it returned {result!r}")


def _finished_job(ctx, iam, job_id: str) -> dict:
    """Poll the report until it leaves IN_PROGRESS, bounded by the check's remaining time."""
    left = ctx.time_left()
    budget = 120.0 if left is None else max(5.0, min(120.0, left - 30.0))
    deadline = time.monotonic() + budget
    while True:
        page = iam.get_service_last_accessed_details(JobId=job_id)
        if page["JobStatus"] != "IN_PROGRESS":
            return page
        if time.monotonic() > deadline:
            raise AssertionError(f"report still IN_PROGRESS after {budget:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GenerateServiceLastAccessedDetails takes only a user, group, role or managed policy ARN:
    an existing instance profile's ARN is refused with InvalidInput, while its role's ARN starts
    a report that completes.
    """
    iam = ctx.client("iam")
    tag = [{"Key": "sim2real", "Value": CHECK}]
    role_name = ctx.unique_name("sim2real-ipr-")
    profile_name = ctx.unique_name("sim2real-ipp-")

    role = iam.create_role(RoleName=role_name, AssumeRolePolicyDocument=_TRUST, Tags=tag)["Role"]
    ctx.on_cleanup(_teardown(lambda n=role_name: iam.delete_role(RoleName=n), "NoSuchEntity"))
    profile = iam.create_instance_profile(InstanceProfileName=profile_name, Tags=tag)[
        "InstanceProfile"]
    ctx.on_cleanup(_teardown(
        lambda n=profile_name: iam.delete_instance_profile(InstanceProfileName=n), "NoSuchEntity"))
    iam.add_role_to_instance_profile(InstanceProfileName=profile_name, RoleName=role_name)
    ctx.on_cleanup(_teardown(
        lambda p=profile_name, r=role_name: iam.remove_role_from_instance_profile(
            InstanceProfileName=p, RoleName=r), "NoSuchEntity"))

    profile_arn = profile["Arn"]
    assert re.fullmatch(rf"arn:aws[\w-]*:iam::{ctx.account}:instance-profile/{re.escape(profile_name)}",
                        profile_arn), f"instance profile ARN has an unexpected form: {profile_arn!r}"
    role_arn = role["Arn"]
    assert re.fullmatch(rf"arn:aws[\w-]*:iam::{ctx.account}:role/{re.escape(role_name)}", role_arn), (
        f"role ARN has an unexpected form: {role_arn!r}"
    )

    read = iam.get_instance_profile(InstanceProfileName=profile_name)["InstanceProfile"]
    assert read["Arn"] == profile_arn, f"the profile reads back as {read['Arn']!r}"

    got = _refusal(lambda: iam.generate_service_last_accessed_details(Arn=profile_arn))
    want = ("InvalidInput", f"Invalid Entity Arn: {profile_arn} is not supported.")
    assert got == want, f"a report on the instance profile's ARN answered {got!r}, expected {want!r}"

    # The legal neighbour: the role inside that profile is a supported entity.
    job_id = iam.generate_service_last_accessed_details(Arn=role_arn)["JobId"]
    assert re.fullmatch(r"[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}", job_id), (
        f"JobId {len(job_id)} chars, not the 36-character job id form"
    )
    page = _finished_job(ctx, iam, job_id)
    assert page["JobStatus"] == "COMPLETED", f"the role's report ended {page['JobStatus']!r}"
    assert page["ServicesLastAccessed"] == [], (
        f"a role with no permissions policies lists services {page['ServicesLastAccessed']!r}"
    )

    still = iam.get_instance_profile(InstanceProfileName=profile_name)["InstanceProfile"]
    names = [r["RoleName"] for r in still["Roles"]]
    assert names == [role_name], f"after the refusal the profile holds roles {names!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
