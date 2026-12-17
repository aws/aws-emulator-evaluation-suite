"""policy-version-get-returns-created-document-and-name."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = 'policy-version-get-returns-created-document-and-name'
GROUP = 'policy-versions'
SERVICES = ['iot']


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` where a failed delete raises."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _drop_policy(iot, name: str) -> None:
    """Delete every non-default version, then the policy itself."""
    for v in iot.list_policy_versions(policyName=name)["policyVersions"]:
        if not v["isDefaultVersion"]:
            iot.delete_policy_version(policyName=name, policyVersionId=v["versionId"])
    iot.delete_policy(policyName=name)


def _document(region: str, account: str, client_id: str, indent: int) -> str:
    stmt = {
        "Effect": "Allow",
        "Action": "iot:Connect",
        "Resource": f"arn:aws:iot:{region}:{account}:client/{client_id}",
    }
    return json.dumps({"Version": "2012-10-17", "Statement": [stmt]}, indent=indent)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """A non-default version reads back with the exact document and policy name it was created
    with, while the policy's default version and document stay those of version 1.
    """
    iot = ctx.client("iot")
    name = ctx.unique_name("sim2real-pv-rel-")
    first = _document(ctx.region, ctx.account, "first-device", 0)
    second = _document(ctx.region, ctx.account, "second-device", 3)

    made = iot.create_policy(
        policyName=name, policyDocument=first, tags=[{"Key": "sim2real", "Value": CHECK}]
    )
    ctx.on_cleanup(_teardown(lambda n=name: _drop_policy(iot, n), "ResourceNotFoundException"))
    assert made["policyVersionId"] == "1", f"a new policy started at {made['policyVersionId']!r}"

    created = iot.create_policy_version(policyName=name, policyDocument=second, setAsDefault=False)
    assert created["isDefaultVersion"] is False, (
        f"setAsDefault=False produced isDefaultVersion={created['isDefaultVersion']!r}"
    )
    assert created["policyVersionId"] == "2", (
        f"the second version got id {created['policyVersionId']!r}, expected '2'"
    )

    got = iot.get_policy_version(policyName=name, policyVersionId=created["policyVersionId"])
    assert got["policyName"] == name, (
        f"GetPolicyVersion policyName {got['policyName']!r} differs from the created {name!r}"
    )
    assert got["policyDocument"] == second, (
        f"GetPolicyVersion document {got['policyDocument']!r} differs from the created {second!r}"
    )
    assert got["policyVersionId"] == created["policyVersionId"], (
        f"GetPolicyVersion id {got['policyVersionId']!r} vs created {created['policyVersionId']!r}"
    )
    assert got["policyArn"] == created["policyArn"], (
        f"GetPolicyVersion ARN {got['policyArn']!r} vs created {created['policyArn']!r}"
    )
    assert got["isDefaultVersion"] is False, (
        f"version 2 reads isDefaultVersion={got['isDefaultVersion']!r} though it was not made default"
    )

    policy = iot.get_policy(policyName=name)
    assert policy["defaultVersionId"] == "1", (
        f"the default moved to {policy['defaultVersionId']!r} after a non-default version"
    )
    assert policy["policyDocument"] == first, (
        f"GetPolicy document {policy['policyDocument']!r} is not version 1's {first!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
