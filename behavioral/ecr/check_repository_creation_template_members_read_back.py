"""repository-creation-template-members-read-back."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "repository-creation-template-members-read-back"
GROUP = "repository-creation-template"
SERVICES = ["ecr"]


def _guarded(undo, *gone: str):
    """A cleanup that tolerates only the resource's own not-found codes."""
    def run_it() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone:
                raise
    return run_it


def _refused(call) -> tuple[str, str]:
    try:
        out = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    raise AssertionError(f"the call should have been refused but returned {out!r}")


def _creation_role(ctx, iam) -> str:
    """A role ECR can assume to create and tag repositories under the template."""
    name = ctx.unique_name("sim2real-rctrole-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": "ecr.amazonaws.com"}, "Action": "sts:AssumeRole"}]}
    arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                          Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_guarded(lambda: iam.delete_role(RoleName=name), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(name)}", arn), (
        f"CreateRole returned an ARN of unexpected form for {name!r}"
    )
    allow = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": ["ecr:CreateRepository", "ecr:TagResource"], "Resource": "*"}]}
    iam.put_role_policy(RoleName=name, PolicyName="create-and-tag", PolicyDocument=json.dumps(allow))
    ctx.on_cleanup(_guarded(lambda: iam.delete_role_policy(RoleName=name, PolicyName="create-and-tag"),
                            "NoSuchEntity"))
    return arn


def _one_template(ecr, prefix: str, budget_s: float = 60.0) -> dict:
    deadline = time.monotonic() + budget_s
    while True:
        found = ecr.describe_repository_creation_templates(prefixes=[prefix])["repositoryCreationTemplates"]
        if found:
            assert len(found) == 1, f"a single-prefix read returned {len(found)} templates"
            return found[0]
        if time.monotonic() > deadline:
            raise AssertionError(f"template {prefix!r} was not readable within {budget_s}s")
        time.sleep(1)


@tags("axis:happy-path", "cap:c1", "concern:representation", "plane:control")
def run(ctx) -> None:
    """Every member CreateRepositoryCreationTemplate is given is returned unchanged by
    DescribeRepositoryCreationTemplates, and the template is gone once deleted.

    Reference: https://docs.aws.amazon.com/AmazonECR/latest/userguide/repository-creation-templates.html
    """
    ecr = ctx.client("ecr")
    role_arn = _creation_role(ctx, ctx.client("iam"))
    prefix = ctx.unique_name("sim2real-rctmembers-").lower() + "/team"
    lifecycle = {"rules": [{"rulePriority": 1, "description": "drop stale untagged images",
                            "selection": {"tagStatus": "untagged", "countType": "sinceImagePushed",
                                          "countUnit": "days", "countNumber": 14},
                            "action": {"type": "expire"}}]}
    policy = {"Version": "2012-10-17", "Statement": [{
        "Sid": "OwnAccountPull", "Effect": "Allow",
        "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": ["ecr:BatchGetImage", "ecr:GetDownloadUrlForLayer"]}]}
    sent = {
        "prefix": prefix,
        "description": "repositories the team pushes into",
        "encryptionConfiguration": {"encryptionType": "AES256"},
        "resourceTags": [{"Key": "sim2real", "Value": CHECK}, {"Key": "cost-centre", "Value": "4471"}],
        "imageTagMutability": "IMMUTABLE_WITH_EXCLUSION",
        "imageTagMutabilityExclusionFilters": [{"filter": "latest", "filterType": "WILDCARD"},
                                               {"filter": "dev-*", "filterType": "WILDCARD"}],
        "repositoryPolicy": json.dumps(policy),
        "lifecyclePolicy": json.dumps(lifecycle),
        "appliedFor": ["CREATE_ON_PUSH", "PULL_THROUGH_CACHE"],
        "customRoleArn": role_arn,
    }
    created = ecr.create_repository_creation_template(**sent)
    ctx.on_cleanup(_guarded(lambda: ecr.delete_repository_creation_template(prefix=prefix),
                            "TemplateNotFoundException"))
    assert created["registryId"] == ctx.account, "CreateRepositoryCreationTemplate named another registry"

    got = _one_template(ecr, prefix)
    for member in ("prefix", "description", "encryptionConfiguration", "imageTagMutability", "customRoleArn"):
        assert got.get(member) == sent[member], f"{member}: read back {got.get(member)!r}, sent {sent[member]!r}"
    assert sorted(got["appliedFor"]) == sorted(sent["appliedFor"]), f"appliedFor read back {got['appliedFor']!r}"
    pairs = sorted((t["Key"], t["Value"]) for t in got["resourceTags"])
    assert pairs == sorted((t["Key"], t["Value"]) for t in sent["resourceTags"]), f"resourceTags read back {pairs!r}"
    filters = sorted((f["filter"], f["filterType"]) for f in got["imageTagMutabilityExclusionFilters"])
    assert filters == [("dev-*", "WILDCARD"), ("latest", "WILDCARD")], f"exclusion filters read back {filters!r}"
    assert json.loads(got["repositoryPolicy"]) == policy, f"repositoryPolicy read back {got['repositoryPolicy']!r}"
    assert json.loads(got["lifecyclePolicy"]) == lifecycle, f"lifecyclePolicy read back {got['lifecyclePolicy']!r}"

    ecr.delete_repository_creation_template(prefix=prefix)
    after = ecr.describe_repository_creation_templates(prefixes=[prefix])["repositoryCreationTemplates"]
    assert after == [], f"a deleted template is still read back: {[t['prefix'] for t in after]!r}"
    code, message = _refused(lambda: ecr.delete_repository_creation_template(prefix=prefix))
    assert (code, message) == (
        "TemplateNotFoundException",
        f"A repository creation template with prefix '{prefix}' is not found in the registry "
        f"with id '{ctx.account}'",
    ), f"deleting it again answered {code!r}: {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
