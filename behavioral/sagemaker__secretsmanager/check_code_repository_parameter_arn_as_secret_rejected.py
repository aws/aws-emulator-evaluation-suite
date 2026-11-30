"""code-repository-parameter-arn-as-secret-rejected."""
from __future__ import annotations

import json

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "code-repository-parameter-arn-as-secret-rejected"
GROUP = "cross-service"
SERVICES = ["sagemaker", "secretsmanager"]

_REPO_URL = "https://example.com/sim2real/model-training.git"
_SECRET_PATTERN = "arn:aws[a-z\\-]*:secretsmanager:[a-z0-9\\-]*:[0-9]{12}:secret:.*"


def _refused(fn):
    """(code, message) of a refused call; an unexpected success raises."""
    try:
        result = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message")
    raise AssertionError(f"expected the call to be refused, but it returned keys {sorted(result)!r}")


def _quiet(fn, missing):
    """A cleanup that treats ``missing`` as already deleted and raises anything else."""
    def undo():
        try:
            fn()
        except ClientError as exc:
            if exc.response["Error"]["Code"] != missing:
                raise
    return undo


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """GitConfig.SecretArn takes only a Secrets Manager secret ARN: a Parameter Store ARN in its place
    is refused on create and on update, and leaves no repository and no changed configuration.
    """
    sm = ctx.client("secretsmanager")
    sg = ctx.client("sagemaker")
    marker = [{"Key": "sim2real", "Value": CHECK}]

    cred = sm.create_secret(
        Name=ctx.unique_name("sim2real-xsvc-gitkey"),
        SecretString=json.dumps({"username": "john-doe", "password": "placeholder-value"}),
        Tags=marker,
    )
    ctx.on_cleanup(_quiet(lambda a=cred["ARN"]: sm.delete_secret(SecretId=a, ForceDeleteWithoutRecovery=True),
                          "ResourceNotFoundException"))
    assert cred["ARN"].split(":", 6)[:6] == ["arn", "aws", "secretsmanager", ctx.region, ctx.account, "secret"], (
        "CreateSecret returned an ARN that is not a secret in this account and Region"
    )

    # Legal neighbour: the same field holding a secret ARN is accepted.
    kept = ctx.unique_name("sim2real-xsvc-repook").replace("_", "-")[:63]
    sg.create_code_repository(
        CodeRepositoryName=kept, GitConfig={"RepositoryUrl": _REPO_URL, "SecretArn": cred["ARN"]}, Tags=marker
    )
    ctx.on_cleanup(_quiet(lambda: sg.delete_code_repository(CodeRepositoryName=kept), "ValidationException"))

    param_arn = f"arn:aws:ssm:{ctx.region}:{ctx.account}:parameter/{ctx.unique_name('sim2real-gitcred')}"
    # The refusal echoes the submitted value; it is replaced by a placeholder so the exact comparison
    # carries only the constraint text and pattern.
    expected = (
        "1 validation error detected: Value '<value>' at 'gitConfig.secretArn' failed to satisfy "
        f"constraint: Member must satisfy regular expression pattern: {_SECRET_PATTERN}"
    )

    refused_name = ctx.unique_name("sim2real-xsvc-repobad").replace("_", "-")[:63]
    try:
        code, message = _refused(lambda: sg.create_code_repository(
            CodeRepositoryName=refused_name,
            GitConfig={"RepositoryUrl": _REPO_URL, "SecretArn": param_arn},
            Tags=marker,
        ))
    except AssertionError:
        ctx.on_cleanup(lambda: sg.delete_code_repository(CodeRepositoryName=refused_name))
        raise
    assert code == "ValidationException", f"a Parameter Store ARN as SecretArn gave {code!r}: {message!r}"
    assert message.count(param_arn) == 1, "the create refusal does not echo the submitted value once"
    assert message.replace(param_arn, "<value>") == expected, f"unexpected create refusal message: {message!r}"

    lookup_code, lookup_message = _refused(lambda: sg.describe_code_repository(CodeRepositoryName=refused_name))
    assert lookup_code == "ValidationException", f"the refused repository answered with {lookup_code!r}"
    refused_arn = f"arn:aws:sagemaker:{ctx.region}:{ctx.account}:code-repository/{refused_name}"
    assert lookup_message.count(refused_arn) == 1, "the lookup refusal does not name the repository's ARN once"
    assert lookup_message.replace(refused_arn, "<arn>") == "Cannot find CodeRepository: <arn>", (
        f"unexpected lookup message for the refused repository: {lookup_message!r}"
    )

    up_code, up_message = _refused(lambda: sg.update_code_repository(
        CodeRepositoryName=kept, GitConfig={"SecretArn": param_arn}
    ))
    assert up_code == "ValidationException", f"updating SecretArn to a parameter ARN gave {up_code!r}"
    assert up_message.count(param_arn) == 1, "the update refusal does not echo the submitted value once"
    assert up_message.replace(param_arn, "<value>") == expected, f"unexpected update refusal message: {up_message!r}"

    config = sg.describe_code_repository(CodeRepositoryName=kept)["GitConfig"]
    assert config.get("SecretArn") == cred["ARN"], "the refused update still replaced the stored SecretArn"
    assert config == {"RepositoryUrl": _REPO_URL, "SecretArn": cred["ARN"]}, (
        f"the accepted repository's GitConfig keys changed to {sorted(config)!r}"
    )


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
