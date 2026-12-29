"""policies-granting-service-access-follows-live-policies-not-the-report."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "policies-granting-service-access-follows-live-policies-not-the-report"
GROUP = "access-advisor"
SERVICES = ["iam"]

_TAG = [{"Key": "sim2real", "Value": CHECK}]
# A report job is named by a lowercase UUID.
_UUID = re.compile(r"^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$")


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


def _deadline(ctx) -> float:
    left = ctx.time_left()
    left = 900.0 if left is None else left
    return time.monotonic() + max(5.0, left - 30.0)


def _until(ctx, read, done, what: str, attempts: int = 25):
    """Read until ``done(answer)``, two seconds apart, within the check's remaining time."""
    deadline = _deadline(ctx)
    answer = None
    for _ in range(attempts):
        answer = read()
        if done(answer):
            return answer
        if time.monotonic() >= deadline:
            break
        time.sleep(2.0)
    raise AssertionError(f"{what} never happened; last answer {answer!r}")


def _granting(iam, arn: str, namespaces: list[str]) -> dict:
    """Namespace -> sorted (PolicyName, PolicyType, EntityType, EntityName) rows, all pages read."""
    out: dict = {}
    kwargs = {"Arn": arn, "ServiceNamespaces": namespaces}
    while True:
        page = iam.list_policies_granting_service_access(**kwargs)
        for entry in page["PoliciesGrantingServiceAccess"]:
            rows = out.setdefault(entry["ServiceNamespace"], [])
            rows.extend(
                (p["PolicyName"], p["PolicyType"], p.get("EntityType"), p.get("EntityName"))
                for p in entry["Policies"]
            )
        if not page.get("IsTruncated"):
            return {k: sorted(v) for k, v in out.items()}
        kwargs["Marker"] = page["Marker"]


def _services(report: dict) -> set:
    return {s["ServiceNamespace"] for s in report["ServicesLastAccessed"]}


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """ListPoliciesGrantingServiceAccess answers from the identity's current policies: a policy
    added after a report completed is listed, and dropped once deleted, while that report stays.

    Reference: https://docs.aws.amazon.com/IAM/latest/APIReference/API_ListPoliciesGrantingServiceAccess.html
    """
    iam = ctx.client("iam")
    name = ctx.unique_name("sim2real-livegrant-")
    user_arn = iam.create_user(UserName=name, Tags=_TAG)["User"]["Arn"]
    ctx.on_cleanup(_teardown(lambda n=name: iam.delete_user(UserName=n), "NoSuchEntity"))

    def put(policy: str, action: str, resource: str) -> None:
        doc = {"Version": "2012-10-17",
               "Statement": [{"Effect": "Allow", "Action": action, "Resource": resource}]}
        iam.put_user_policy(UserName=name, PolicyName=policy, PolicyDocument=json.dumps(doc))

    put("queue-read", "sqs:GetQueueAttributes", f"arn:aws:sqs:{ctx.region}:{ctx.account}:{name}")
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_user_policy(UserName=n, PolicyName="queue-read"), "NoSuchEntity"
    ))
    queue_row = [("queue-read", "INLINE", "USER", name)]

    def fresh_report() -> dict:
        job = iam.generate_service_last_accessed_details(Arn=user_arn)["JobId"]
        assert _UUID.match(job), f"the user report JobId is not a lowercase UUID: {job!r}"
        done = _until(ctx, lambda: iam.get_service_last_accessed_details(JobId=job),
                      lambda r: r["JobStatus"] != "IN_PROGRESS", "the report job ending")
        return {"job": job, **done}

    # The inline policy reaches the report generator shortly after PutUserPolicy returns.
    report = _until(ctx, fresh_report,
                    lambda r: r["JobStatus"] != "COMPLETED" or _services(r), "a non-empty report",
                    attempts=8)
    assert report["JobStatus"] == "COMPLETED", f"report job ended {report['JobStatus']!r}"
    assert _services(report) == {"sqs"}, (
        f"the report covers {sorted(_services(report))!r}; the one policy grants only sqs"
    )

    put("topic-read", "sns:GetTopicAttributes", f"arn:aws:sns:{ctx.region}:{ctx.account}:{name}")
    ctx.on_cleanup(_teardown(
        lambda n=name: iam.delete_user_policy(UserName=n, PolicyName="topic-read"), "NoSuchEntity"
    ))
    with_topic = {"sqs": queue_row, "sns": [("topic-read", "INLINE", "USER", name)]}
    got = _until(ctx, lambda: _granting(iam, user_arn, ["sqs", "sns"]),
                 lambda g: g == with_topic, "the added policy being listed for sns")
    assert got == with_topic, f"policies granting sqs and sns were {got!r}"

    frozen = iam.get_service_last_accessed_details(JobId=report["job"])
    assert _services(frozen) == {"sqs"}, (
        f"the completed report now covers {sorted(_services(frozen))!r}; it was generated with sqs only"
    )

    iam.delete_user_policy(UserName=name, PolicyName="topic-read")
    without = {"sqs": queue_row, "sns": []}
    got = _until(ctx, lambda: _granting(iam, user_arn, ["sqs", "sns"]),
                 lambda g: g.get("sns", []) == [], "the deleted policy leaving the sns list")
    got.setdefault("sns", [])
    assert got == without, f"after deleting the sns policy the listing was {got!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
