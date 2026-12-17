"""last-accessed-report-refused-once-group-deleted."""
from __future__ import annotations

import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "last-accessed-report-refused-once-group-deleted"
GROUP = "last-accessed"
SERVICES = ["iam"]


def _refused(fn):
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds raises AssertionError."""
    try:
        out = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected a refusal, the call returned {sorted(out)!r}")


def _completed(iam, job, budget_s):
    """Read the report job until it leaves IN_PROGRESS and return its final status."""
    deadline = time.monotonic() + budget_s
    while True:
        status = iam.get_service_last_accessed_details(JobId=job)["JobStatus"]
        if status != "IN_PROGRESS":
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"report job still IN_PROGRESS after {budget_s:.0f}s")
        time.sleep(2)


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A group's last-accessed report completes while the group exists; once the group is deleted,
    generating a report for the same ARN is refused NoSuchEntity naming that ARN.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_GenerateServiceLastAccessedDetails.html
    """
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-gonegrp-")
    arn = iam.create_group(GroupName=name)["Group"]["Arn"]
    ctx.on_cleanup(lambda: _drop_group(iam, name))

    job = iam.generate_service_last_accessed_details(Arn=arn)["JobId"]
    status = _completed(iam, job, min(90.0, (ctx.time_left() or 900.0) / 3))
    assert status == "COMPLETED", f"the live group's report ended {status!r}, expected 'COMPLETED'"

    iam.delete_group(GroupName=name)
    code, message = _refused(lambda: iam.generate_service_last_accessed_details(Arn=arn))
    assert code == "NoSuchEntity", (
        f"generating a report for the deleted group's ARN answered {code!r}, expected NoSuchEntity"
    )
    assert message.startswith("ARN ") and message.endswith(" does not exist."), (
        f"the refusal reads {message!r}, expected 'ARN <arn> does not exist.'"
    )
    assert arn in message, f"the refusal does not name the deleted group's ARN: {message!r}"


def _drop_group(iam, name):
    """Delete the group; one already deleted by the body is done."""
    try:
        iam.delete_group(GroupName=name)
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "NoSuchEntity":
            raise


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
