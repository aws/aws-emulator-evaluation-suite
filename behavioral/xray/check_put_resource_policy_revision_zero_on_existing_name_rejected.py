"""put-resource-policy-revision-zero-on-existing-name-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-resource-policy-revision-zero-on-existing-name-rejected"
GROUP = "resource-policy"
SERVICES = ["xray"]


def _grant(account: str, sid: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": sid,
            "Effect": "Allow",
            "Principal": {"Service": "sns.amazonaws.com"},
            "Action": "xray:PutTraceSegments",
            "Resource": "*",
            "Condition": {"StringEquals": {"aws:SourceAccount": account}},
        }],
    })


def _refusal(fn):
    """(code, message) of the ClientError ``fn`` raises; a success fails the check."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response.get("Error", {})
        return err.get("Code"), err.get("Message")
    raise AssertionError(f"the request was expected to be refused but succeeded: {answer!r}")


def _drop_policy(xray, name):
    try:
        xray.delete_resource_policy(PolicyName=name)
    except ClientError as exc:
        if exc.response.get("Error", {}).get("Code") != "InvalidRequestException":
            raise


def _listed(xray, name):
    hits = []
    token = None
    while True:
        extra = {"NextToken": token} if token else {}
        page = xray.list_resource_policies(**extra)
        hits.extend(p for p in page.get("ResourcePolicies", []) if p["PolicyName"] == name)
        token = page.get("NextToken")
        if not token:
            return hits


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Revision id 0 means create-only: PutResourcePolicy with it creates a new policy, and on a name
    that already exists it is refused with InvalidPolicyRevisionIdException, leaving the policy as is.

    Reference: https://docs.aws.amazon.com/xray/latest/api/API_PutResourcePolicy.html
    """
    xray = ctx.client("xray")
    name = ctx.unique_name("sim2real-rpzero-")
    original = _grant(ctx.account, "Original")

    # Positive control: revision 0 on an unused name creates the policy.
    created = xray.put_resource_policy(
        PolicyName=name, PolicyDocument=original, PolicyRevisionId="0"
    )["ResourcePolicy"]
    ctx.on_cleanup(lambda n=name: _drop_policy(xray, n))
    revision = created["PolicyRevisionId"]
    assert json.loads(created["PolicyDocument"]) == json.loads(original), (
        f"create-only Put answered document {created['PolicyDocument']!r}"
    )

    code, message = _refusal(
        lambda: xray.put_resource_policy(
            PolicyName=name, PolicyDocument=_grant(ctx.account, "Overwrite"), PolicyRevisionId="0"
        )
    )
    # The message names the policy; it is graded with that run-unique name abstracted.
    shape = (message or "").replace(name, "<policy-name>")
    assert (code, shape) == (
        "InvalidPolicyRevisionIdException",
        "Another concurrent request has modified the resource policy <policy-name>",
    ), f"create-only Put on an existing name answered {code!r}: {message!r}"

    hits = _listed(xray, name)
    assert len(hits) == 1, f"ListResourcePolicies holds {len(hits)} entries named the policy"
    assert hits[0]["PolicyRevisionId"] == revision, (
        f"the refused Put moved the revision to {hits[0]['PolicyRevisionId']!r}"
    )
    assert json.loads(hits[0]["PolicyDocument"]) == json.loads(original), (
        f"the refused Put changed the document to {hits[0]['PolicyDocument']!r}"
    )

    # The same document is accepted once the request names the current revision.
    updated = xray.put_resource_policy(
        PolicyName=name, PolicyDocument=_grant(ctx.account, "Overwrite"), PolicyRevisionId=revision
    )["ResourcePolicy"]
    assert updated["PolicyRevisionId"] != revision, "a Put on the current revision kept the revision"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
