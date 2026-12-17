"""deleted-repository-policy-reads-not-found-while-a-sibling-policy-stays."""
from __future__ import annotations

import json
import re

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deleted-repository-policy-reads-not-found-while-a-sibling-policy-stays"
GROUP = "repository-policies"
SERVICES = ["codeartifact"]


def _teardown(undo, *not_found: str):
    """A cleanup that runs ``undo()`` and treats only the named not-found codes as done."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """The (code, message) a call is refused with; a call that succeeds raises instead."""
    try:
        answer = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused, but it returned {answer!r}")


def _document(partition, account, sid, action):
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [{
            "Sid": sid, "Effect": "Allow",
            "Principal": {"AWS": f"arn:{partition}:iam::{account}:root"},
            "Action": action, "Resource": "*",
        }],
    })


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """Once a repository's permissions policy is deleted, reading it is refused as not found while
    a sibling keeps its document and revision; a repeat delete names no document and a new one sets.
    """
    ca = ctx.client("codeartifact")
    domain = ctx.unique_name("sim2real-rpdel-").lower()
    first = ctx.unique_name("sim2real-rpdel-a-")
    second = ctx.unique_name("sim2real-rpdel-b-")
    tag = [{"key": "sim2real", "value": CHECK}]

    ca.create_domain(domain=domain, tags=tag)
    ctx.on_cleanup(_teardown(lambda: ca.delete_domain(domain=domain), "ResourceNotFoundException"))
    arns = {}
    for repo in (first, second):
        made = ca.create_repository(domain=domain, repository=repo, tags=tag)["repository"]
        ctx.on_cleanup(_teardown(lambda r=repo: ca.delete_repository(domain=domain, repository=r),
                                 "ResourceNotFoundException"))
        assert re.fullmatch(
            rf"arn:[a-z-]+:codeartifact:{re.escape(ctx.region)}:{ctx.account}:"
            rf"repository/{re.escape(domain)}/{re.escape(repo)}", made["arn"]), (
            f"CreateRepository returned an ARN of unexpected shape: {made['arn']!r}"
        )
        arns[repo] = made["arn"]
    partition = arns[first].split(":")[1]

    read_doc = _document(partition, ctx.account, "OwnerReads", "codeartifact:ReadFromRepository")
    set_first = ca.put_repository_permissions_policy(
        domain=domain, repository=first, policyDocument=read_doc)["policy"]
    set_second = ca.put_repository_permissions_policy(
        domain=domain, repository=second, policyDocument=read_doc)["policy"]
    assert set_first["resourceArn"] == arns[first], (
        f"the first policy names resource {set_first['resourceArn']!r}"
    )
    for answer in (set_first, set_second):
        assert re.fullmatch(r"\S{1,100}", answer.get("revision") or ""), (
            f"PutRepositoryPermissionsPolicy returned revision {answer.get('revision')!r}"
        )

    deleted = ca.delete_repository_permissions_policy(domain=domain, repository=first)["policy"]
    assert deleted["revision"] == set_first["revision"], (
        f"the delete returned revision {deleted['revision']!r}, expected {set_first['revision']!r}"
    )
    assert json.loads(deleted["document"]) == json.loads(read_doc), (
        f"the delete returned document {deleted['document']!r}"
    )

    no_policy = ("ResourceNotFoundException",
                 f"No policy found for (domain, repo): ({domain}, {first})")
    gone = _refusal(lambda: ca.get_repository_permissions_policy(domain=domain, repository=first))
    assert gone == no_policy, f"reading the deleted policy answered {gone!r}, expected {no_policy!r}"

    sibling = ca.get_repository_permissions_policy(domain=domain, repository=second)["policy"]
    assert (sibling["revision"], sibling["resourceArn"]) == (set_second["revision"], arns[second]), (
        f"the sibling's policy now reads revision {sibling['revision']!r} on "
        f"{sibling['resourceArn']!r}"
    )
    assert json.loads(sibling["document"]) == json.loads(read_doc), (
        f"the sibling's document changed to {sibling['document']!r}"
    )

    again = ca.delete_repository_permissions_policy(domain=domain, repository=first)["policy"]
    assert again == {"resourceArn": arns[first]}, (
        f"a repeat delete returned {again!r}, expected only the repository's resourceArn"
    )
    still = _refusal(lambda: ca.get_repository_permissions_policy(domain=domain, repository=first))
    assert still == no_policy, f"after the repeat delete the read answered {still!r}"

    write_doc = _document(partition, ctx.account, "OwnerPublishes", "codeartifact:PublishPackageVersion")
    reset = ca.put_repository_permissions_policy(
        domain=domain, repository=first, policyDocument=write_doc)["policy"]
    assert re.fullmatch(r"\S{1,100}", reset.get("revision") or ""), (
        f"the put after the delete returned revision {reset.get('revision')!r}"
    )
    assert reset["revision"] != deleted["revision"], (
        f"the put after the delete reused the deleted policy's revision {reset['revision']!r}"
    )
    fresh = ca.get_repository_permissions_policy(domain=domain, repository=first)["policy"]
    assert fresh["revision"] == reset["revision"], (
        f"the policy reads revision {fresh['revision']!r}, expected {reset['revision']!r}"
    )
    statement = json.loads(fresh["document"])["Statement"][0]
    assert (statement["Sid"], statement["Action"]) == (
        "OwnerPublishes", "codeartifact:PublishPackageVersion"), (
        f"the policy set after the delete reads {statement!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
