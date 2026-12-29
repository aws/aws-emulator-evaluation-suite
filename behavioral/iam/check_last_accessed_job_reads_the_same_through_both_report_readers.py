"""last-accessed-job-reads-the-same-through-both-report-readers."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "last-accessed-job-reads-the-same-through-both-report-readers"
GROUP = "access-advisor"
SERVICES = ["iam"]

_JOB_ID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the named not-found codes count as already gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


@tags("axis:happy-path", "cap:c4", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A job is watched to its end through the entities reader alone, and the plain reader then
    reports the same JobStatus, JobCreationDate and JobCompletionDate for that JobId.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_GenerateServiceLastAccessedDetails.html
    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_GetServiceLastAccessedDetailsWithEntities.html
    """
    iam = ctx.client("iam")
    group = ctx.unique_name("sim2real-twoview-")
    iam.create_group(GroupName=group)
    ctx.on_cleanup(_teardown(lambda g=group: iam.delete_group(GroupName=g), "NoSuchEntity"))
    doc = {
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": "sns:GetTopicAttributes",
                       "Resource": f"arn:aws:sns:{ctx.region}:{ctx.account}:{group}"}],
    }
    iam.put_group_policy(GroupName=group, PolicyName="topic-read", PolicyDocument=json.dumps(doc))
    ctx.on_cleanup(_teardown(
        lambda g=group: iam.delete_group_policy(GroupName=g, PolicyName="topic-read"),
        "NoSuchEntity",
    ))
    group_arn = iam.get_group(GroupName=group)["Group"]["Arn"]

    left = ctx.time_left()
    left = 900.0 if left is None else left
    deadline = time.monotonic() + max(5.0, left - 30.0)

    def watched_job():
        """A new job on the group, read only through the entities reader until it ends."""
        job = iam.generate_service_last_accessed_details(Arn=group_arn)["JobId"]
        answer = None
        for _ in range(25):
            answer = iam.get_service_last_accessed_details_with_entities(
                JobId=job, ServiceNamespace="sns"
            )
            if answer["JobStatus"] != "IN_PROGRESS" or time.monotonic() >= deadline:
                break
            time.sleep(2.0)
        return job, answer

    # A new inline policy reaches the report generator shortly after PutGroupPolicy returns.
    for _ in range(6):
        job_id, seen = watched_job()
        assert _JOB_ID.match(job_id), f"JobId is not a 36-character lowercase UUID: {job_id!r}"
        assert seen["JobStatus"] == "COMPLETED", (
            f"the entities reader ended on {seen['JobStatus']!r}, expected 'COMPLETED'"
        )
        plain = iam.get_service_last_accessed_details(JobId=job_id)
        if plain["ServicesLastAccessed"] or time.monotonic() >= deadline:
            break
        time.sleep(2.0)
    assert "JobCompletionDate" in seen, f"a COMPLETED job has no JobCompletionDate: {seen!r}"
    assert seen["JobCompletionDate"] >= seen["JobCreationDate"], (
        f"completion {seen['JobCompletionDate']!r} precedes creation {seen['JobCreationDate']!r}"
    )
    assert seen["EntityDetailsList"] == [], (
        f"a group with no members lists entities for sns: {seen['EntityDetailsList']!r}"
    )

    got = (plain["JobStatus"], plain["JobCreationDate"], plain.get("JobCompletionDate"))
    want = (seen["JobStatus"], seen["JobCreationDate"], seen["JobCompletionDate"])
    assert got == want, f"the plain reader reports {got!r}, the entities reader {want!r}"
    assert plain["JobType"] == "SERVICE_LEVEL", (
        f"a job generated without Granularity has JobType {plain['JobType']!r}"
    )
    namespaces = {s["ServiceNamespace"] for s in plain["ServicesLastAccessed"]}
    assert namespaces == {"sns"}, (
        f"the group's report covers {sorted(namespaces)!r}; its one policy grants only sns"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
