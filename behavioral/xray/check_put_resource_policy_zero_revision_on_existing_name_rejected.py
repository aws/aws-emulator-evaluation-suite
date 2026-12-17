"""put-resource-policy-zero-revision-on-existing-name-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "put-resource-policy-zero-revision-on-existing-name-rejected"
GROUP = "resource-policies"
SERVICES = ["xray"]


def _document(account: str, sid: str) -> str:
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": sid,
            "Effect": "Allow",
            "Principal": {"AWS": f"arn:aws:iam::{account}:root"},
            "Action": ["xray:PutTraceSegments"],
            "Resource": "*",
        }],
    })


def _listed(xr, name: str) -> list:
    rows = []
    for page in xr.get_paginator("list_resource_policies").paginate():
        rows.extend(p for p in page["ResourcePolicies"] if p["PolicyName"] == name)
    return rows


def _refusal(fn) -> tuple:
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"expected the call to be refused, but it succeeded: {result!r}")


@tags("axis:rejection", "cap:c2", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """A policy name is unique in the account: a second Put of the name updates it in place, and a
    Put with PolicyRevisionId 0 on the existing name is refused, leaving that one policy unchanged.

    Reference: https://docs.aws.amazon.com/xray/latest/api/API_PutResourcePolicy.html
    """
    xr = ctx.client("xray")
    name = ctx.unique_name("sim2real-xray-rp-")

    first = xr.put_resource_policy(
        PolicyName=name, PolicyDocument=_document(ctx.account, "First"), PolicyRevisionId="0",
    )["ResourcePolicy"]
    ctx.on_cleanup(lambda: xr.delete_resource_policy(PolicyName=name))
    assert first["PolicyName"] == name, f"created policy name was {first['PolicyName']!r}"

    second = xr.put_resource_policy(
        PolicyName=name, PolicyDocument=_document(ctx.account, "Second"),
    )["ResourcePolicy"]
    assert second["PolicyRevisionId"] != first["PolicyRevisionId"], (
        f"an update must move the revision, it stayed {second['PolicyRevisionId']!r}"
    )
    rows = _listed(xr, name)
    assert len(rows) == 1, f"one name must hold one policy, ListResourcePolicies gave {len(rows)}"
    assert json.loads(rows[0]["PolicyDocument"])["Statement"][0]["Sid"] == "Second", (
        f"the listed policy must be the updated document, got {rows[0]['PolicyDocument']!r}"
    )

    refused = _refusal(lambda: xr.put_resource_policy(
        PolicyName=name, PolicyDocument=_document(ctx.account, "Third"), PolicyRevisionId="0",
    ))
    assert refused == (
        "InvalidPolicyRevisionIdException",
        f"Another concurrent request has modified the resource policy {name}",
    ), f"revision 0 on an existing name must be refused, got {refused!r}"

    rows = _listed(xr, name)
    assert [(r["PolicyRevisionId"], json.loads(r["PolicyDocument"])["Statement"][0]["Sid"])
            for r in rows] == [(second["PolicyRevisionId"], "Second")], (
        f"the refused Put must leave the one policy at its second revision, got {rows!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
