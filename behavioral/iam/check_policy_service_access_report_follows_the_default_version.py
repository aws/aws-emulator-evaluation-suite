"""policy-service-access-report-follows-the-default-version."""
from __future__ import annotations

import json
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "policy-service-access-report-follows-the-default-version"
GROUP = "access-advisor"
SERVICES = ["iam"]


def _doc(*actions: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{"Effect": "Allow", "Action": list(actions), "Resource": "*"}],
    })


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes mean it is gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _delete_policy(iam, arn: str) -> None:
    """Delete every non-default version, then the policy itself."""
    for v in iam.list_policy_versions(PolicyArn=arn)["Versions"]:
        if not v["IsDefaultVersion"]:
            iam.delete_policy_version(PolicyArn=arn, VersionId=v["VersionId"])
    iam.delete_policy(PolicyArn=arn)


def _start_job(iam, arn: str) -> str:
    """Start a report for ``arn``, retrying while a just-created entity is not yet visible."""
    for attempt in range(8):
        try:
            return iam.generate_service_last_accessed_details(Arn=arn)["JobId"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "NoSuchEntity" or attempt == 7:
                raise
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError("unreachable")


def _namespaces(iam, arn: str, budget_s: float) -> set[str]:
    """The service namespaces of a completed service-level report for ``arn``."""
    job = _start_job(iam, arn)
    stop = time.monotonic() + budget_s
    while True:
        page = iam.get_service_last_accessed_details(JobId=job)
        if page["JobStatus"] != "IN_PROGRESS":
            break
        if time.monotonic() > stop:
            raise AssertionError(f"report still IN_PROGRESS after {budget_s:.0f}s")
        time.sleep(2)
    assert page["JobStatus"] == "COMPLETED", f"report ended {page['JobStatus']!r}, not COMPLETED"
    found = {e["ServiceNamespace"] for e in page["ServicesLastAccessed"]}
    while page.get("IsTruncated"):
        page = iam.get_service_last_accessed_details(JobId=job, Marker=page["Marker"])
        found |= {e["ServiceNamespace"] for e in page["ServicesLastAccessed"]}
    return found


def _until(iam, arn: str, want: set[str], ctx, phase: str) -> None:
    """Regenerate the report until it lists ``want``; a new default version propagates."""
    left = ctx.time_left()
    left = 600.0 if left is None else left
    seen: set[str] = set()
    for attempt in range(8):
        seen = _namespaces(iam, arn, max(30.0, min(120.0, left / 6)))
        if seen == want:
            return
        time.sleep(min(2 ** attempt, 15))
    raise AssertionError(f"{phase}: the policy's report listed {sorted(seen)!r}, expected {sorted(want)!r}")


@tags("axis:happy-path", "cap:c2", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A managed policy's service access report lists the services of its default version only:
    a version created with SetAsDefault moves the report, and restoring v1 moves it back.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_CreatePolicyVersion.html
    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_GenerateServiceLastAccessedDetails.html
    """
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-polsvc-")

    policy = iam.create_policy(
        PolicyName=name, PolicyDocument=_doc("s3:ListAllMyBuckets"),
        Tags=[{"Key": "sim2real", "Value": name}],
    )["Policy"]
    arn = policy["Arn"]
    ctx.on_cleanup(_teardown(lambda a=arn: _delete_policy(iam, a), "NoSuchEntity"))
    assert policy["DefaultVersionId"] == "v1", f"a new policy's default was {policy['DefaultVersionId']!r}"

    _until(iam, arn, {"s3"}, ctx, "v1 default")

    v2 = iam.create_policy_version(
        PolicyArn=arn, PolicyDocument=_doc("sqs:ListQueues", "sns:ListTopics"), SetAsDefault=True
    )["PolicyVersion"]
    assert v2["VersionId"] == "v2" and v2["IsDefaultVersion"] is True, (
        f"CreatePolicyVersion with SetAsDefault answered {v2['VersionId']!r} "
        f"default={v2['IsDefaultVersion']!r}"
    )
    default_now = iam.get_policy(PolicyArn=arn)["Policy"]["DefaultVersionId"]
    assert default_now == "v2", f"GetPolicy names {default_now!r} the default after SetAsDefault"
    v1_flag = iam.get_policy_version(PolicyArn=arn, VersionId="v1")["PolicyVersion"]["IsDefaultVersion"]
    assert v1_flag is False, f"v1 still reads IsDefaultVersion={v1_flag!r} once v2 is the default"

    _until(iam, arn, {"sns", "sqs"}, ctx, "v2 default")

    iam.set_default_policy_version(PolicyArn=arn, VersionId="v1")
    _until(iam, arn, {"s3"}, ctx, "v1 restored")


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
