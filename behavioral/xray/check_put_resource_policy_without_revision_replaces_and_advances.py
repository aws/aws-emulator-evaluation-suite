"""put-resource-policy-without-revision-replaces-and-advances."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-resource-policy-without-revision-replaces-and-advances"
GROUP = "resource-policy"
SERVICES = ["xray"]


def _sns_grant(account: str, actions) -> str:
    """A policy letting SNS topics of this account send trace data."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": "SnsActiveTracing",
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": actions,
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:SourceAccount": account}},
        }],
    })


def _drop_policy(xray, name):
    try:
        xray.delete_resource_policy(PolicyName=name)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "InvalidRequestException":
            raise


def _listed(xray, name):
    """Every ListResourcePolicies entry named ``name``."""
    hits = []
    token = None
    while True:
        extra = {"NextToken": token} if token else {}
        page = xray.list_resource_policies(**extra)
        hits.extend(p for p in page.get("ResourcePolicies", []) if p["PolicyName"] == name)
        token = page.get("NextToken")
        if not token:
            return hits


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """PutResourcePolicy with no revision id creates the policy, and a second such Put replaces its
    document under a new revision id; the listing then holds one policy with the new document.

    Reference: https://docs.aws.amazon.com/xray/latest/api/API_PutResourcePolicy.html
    """
    xray = ctx.client("xray")
    name = ctx.unique_name("sim2real-rpupsert-")
    first_doc = _sns_grant(ctx.account, "xray:PutTraceSegments")
    second_doc = _sns_grant(
        ctx.account, ["xray:PutTraceSegments", "xray:GetSamplingRules", "xray:GetSamplingTargets"]
    )

    first = xray.put_resource_policy(PolicyName=name, PolicyDocument=first_doc)["ResourcePolicy"]
    ctx.on_cleanup(lambda n=name: _drop_policy(xray, n))
    rev1 = first["PolicyRevisionId"]
    assert first["PolicyName"] == name, f"created policy is named {first['PolicyName']!r}"
    assert json.loads(first["PolicyDocument"]) == json.loads(first_doc), (
        f"create answered document {first['PolicyDocument']!r}"
    )

    second = xray.put_resource_policy(PolicyName=name, PolicyDocument=second_doc)["ResourcePolicy"]
    rev2 = second["PolicyRevisionId"]
    assert rev2 != rev1, f"replacing the document kept revision id {rev1!r}"
    assert json.loads(second["PolicyDocument"]) == json.loads(second_doc), (
        f"replace answered document {second['PolicyDocument']!r}"
    )

    hits = _listed(xray, name)
    assert len(hits) == 1, f"ListResourcePolicies holds {len(hits)} entries named the policy"
    assert hits[0]["PolicyRevisionId"] == rev2, (
        f"listed revision {hits[0]['PolicyRevisionId']!r} is not the latest Put's revision"
    )
    assert json.loads(hits[0]["PolicyDocument"]) == json.loads(second_doc), (
        f"listed document is {hits[0]['PolicyDocument']!r}, not the replacement"
    )

    # The revision the replace returned is the one the lock now accepts.
    third = xray.put_resource_policy(
        PolicyName=name, PolicyDocument=first_doc, PolicyRevisionId=rev2
    )["ResourcePolicy"]
    assert third["PolicyRevisionId"] not in (rev1, rev2), (
        f"a Put on revision {rev2!r} answered an already-used revision"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
