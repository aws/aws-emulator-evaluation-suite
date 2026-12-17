"""modify-launch-template-default-version-grant-scoped-to-one-template-rejected-on-another."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "modify-launch-template-default-version-grant-scoped-to-one-template-rejected-on-another"
GROUP = "launch-template-permissions"
SERVICES = ["ec2", "iam", "sts"]

# After the deterministic head: a details link and an authorization id it embeds, then the blob.
_TAIL = re.compile(
    r"(\S+) for complete details, or call the GetRequestAuthorizationDetails API with the "
    r"following authorization id: (\w+)\. Encoded authorization failure message: (\S+)"
)


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()``; only the resource's own not-found codes count as gone."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refusal(fn) -> tuple[str, str]:
    """(code, message) of the ClientError ``fn`` raises; a call that succeeds raises."""
    try:
        answer = fn()
    except ClientError as exc:
        err = exc.response["Error"]
        return err["Code"], err["Message"]
    raise AssertionError(f"expected the call to be refused, it answered {answer!r}")


def _retry_while_unauthorized(step: str, fn, attempts: int = 10):
    """IAM changes and a new session's credentials reach EC2 late; retry first use with backoff."""
    delay = 1.0
    for attempt in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if code not in ("UnauthorizedOperation", "AccessDenied", "AuthFailure"):
                raise
            if attempt == attempts - 1:
                raise AssertionError(f"{step}: still {code} after {attempts} attempts") from exc
        time.sleep(delay)
        delay = min(delay * 2, 30.0)
    raise AssertionError("unreachable")


def _role_policy(template_arns: list[str]) -> str:
    """Create versions on any template; set the default only on the listed templates."""
    return json.dumps({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": "ec2:DescribeLaunchTemplates", "Resource": "*"},
            {"Effect": "Allow", "Action": "ec2:CreateLaunchTemplateVersion", "Resource": "*"},
            {"Effect": "Allow", "Action": "ec2:ModifyLaunchTemplate", "Resource": template_arns},
        ],
    })


def _new_template(ctx, ec2, label: str) -> tuple[str, str]:
    name = ctx.unique_name(f"sim2real-xsvc-lt-{label}")
    lt = ec2.create_launch_template(
        LaunchTemplateName=name,
        LaunchTemplateData={"InstanceType": "t3.micro"},
        TagSpecifications=[{"ResourceType": "launch-template",
                            "Tags": [{"Key": "sim2real", "Value": CHECK}]}],
    )["LaunchTemplate"]
    lt_id = lt["LaunchTemplateId"]
    ctx.on_cleanup(_teardown(lambda i=lt_id: ec2.delete_launch_template(LaunchTemplateId=i),
                             "InvalidLaunchTemplateId.NotFound"))
    assert re.fullmatch(r"lt-[0-9a-f]{17}", lt_id), f"launch template id shape: {lt_id!r}"
    return lt_id, name


def _defaults(ec2, ids: list[str]) -> dict[str, tuple[int, int]]:
    rows = ec2.describe_launch_templates(LaunchTemplateIds=ids)["LaunchTemplates"]
    return {r["LaunchTemplateId"]: (r["DefaultVersionNumber"], r["LatestVersionNumber"]) for r in rows}


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """Under one role policy whose ec2:ModifyLaunchTemplate grant names one of two twin templates, the
    role moves the named template's default version and is refused moving the other's.

    Reference: https://docs.aws.amazon.com/AWSEC2/latest/UserGuide/permissions-for-launch-templates.html
    """
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    me = sts.get_caller_identity()
    partition = me["Arn"].split(":")[1]

    allowed_id, _ = _new_template(ctx, ec2, "granted")
    denied_id, _ = _new_template(ctx, ec2, "withheld")
    arn_of = {i: f"arn:{partition}:ec2:{ctx.region}:{ctx.account}:launch-template/{i}"
              for i in (allowed_id, denied_id)}

    role = ctx.unique_name("sim2real-xsvc-ltmod")
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Action": "sts:AssumeRole",
        "Principal": {"AWS": f"arn:{partition}:iam::{ctx.account}:root"}}]}
    role_arn = iam.create_role(RoleName=role, AssumeRolePolicyDocument=json.dumps(trust),
                               Tags=[{"Key": "sim2real", "Value": CHECK}])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert role_arn == f"arn:{partition}:iam::{ctx.account}:role/{role}", f"role arn {role_arn!r}"
    iam.put_role_policy(RoleName=role, PolicyName="launch-template-default",
                        PolicyDocument=_role_policy([arn_of[allowed_id]]))
    ctx.on_cleanup(_teardown(lambda: iam.delete_role_policy(RoleName=role,
                                                            PolicyName="launch-template-default"),
                             "NoSuchEntity"))

    session = ctx.unique_name("ltmod")
    creds = _retry_while_unauthorized(
        "AssumeRole", lambda: sts.assume_role(RoleArn=role_arn, RoleSessionName=session)["Credentials"])
    as_role = {"aws_access_key_id": creds["AccessKeyId"],
               "aws_secret_access_key": creds["SecretAccessKey"],
               "aws_session_token": creds["SessionToken"]}
    role_ec2 = ctx.client("ec2", creds=as_role)
    caller = ctx.client("sts", creds=as_role).get_caller_identity()["Arn"]
    assert caller == f"arn:{partition}:sts::{ctx.account}:assumed-role/{role}/{session}", (
        f"assumed-role caller {caller!r}")

    # Positive control: the twin the grant names takes the same change from the same session.
    v2 = _retry_while_unauthorized("version on the granted template", lambda: role_ec2.create_launch_template_version(
        LaunchTemplateId=allowed_id, SourceVersion="1",
        LaunchTemplateData={"InstanceType": "t3.small"}))["LaunchTemplateVersion"]
    assert v2["VersionNumber"] == 2, f"granted template new version {v2['VersionNumber']!r}"
    moved = _retry_while_unauthorized("default on the granted template", lambda: role_ec2.modify_launch_template(
        LaunchTemplateId=allowed_id, DefaultVersion="2"))["LaunchTemplate"]
    assert moved["DefaultVersionNumber"] == 2, f"granted default after modify {moved!r}"

    # The withheld template: creating a version is allowed, moving the default is not.
    w2 = role_ec2.create_launch_template_version(
        LaunchTemplateId=denied_id, SourceVersion="1",
        LaunchTemplateData={"InstanceType": "t3.small"})["LaunchTemplateVersion"]
    assert w2["VersionNumber"] == 2, f"withheld template new version {w2['VersionNumber']!r}"
    code, message = _refusal(lambda: role_ec2.modify_launch_template(
        LaunchTemplateId=denied_id, DefaultVersion="2"))
    head = (
        f"You are not authorized to perform this operation. User: {caller} is not authorized to "
        f"perform: ec2:ModifyLaunchTemplate on resource: {arn_of[denied_id]} because no "
        f"identity-based policy allows the ec2:ModifyLaunchTemplate action."
    )
    tail = message.partition(" Go to ")[2]
    shape = _TAIL.fullmatch(tail)
    assert shape and shape.group(2) in shape.group(1), f"refusal message tail {message!r}"
    assert (code, message) == ("UnauthorizedOperation", f"{head} Go to {tail}"), (
        f"ModifyLaunchTemplate on the withheld template answered {(code, message)!r}")
    blob = shape.group(3)

    decoded = json.loads(sts.decode_authorization_message(EncodedMessage=blob)["DecodedMessage"])
    context = decoded["context"]
    assert decoded["allowed"] is False, f"decoded allowed {decoded['allowed']!r}"
    assert decoded["explicitDeny"] is False, f"decoded explicitDeny {decoded['explicitDeny']!r}"
    assert context["action"] == "ModifyLaunchTemplate", f"decoded action {context['action']!r}"
    assert context["resource"] == arn_of[denied_id], f"decoded resource {context['resource']!r}"
    assert context["principal"]["arn"] == caller, f"decoded principal {context['principal']!r}"

    seen = _defaults(ec2, [allowed_id, denied_id])
    assert seen == {allowed_id: (2, 2), denied_id: (1, 2)}, (
        f"(default, latest) per template after the refusal: {seen!r}")

    # The withheld twin accepts the change from a principal whose policy allows it.
    owner_move = ec2.modify_launch_template(LaunchTemplateId=denied_id, DefaultVersion="2")
    assert owner_move["LaunchTemplate"]["DefaultVersionNumber"] == 2, f"owner modify {owner_move!r}"
    seen = _defaults(ec2, [allowed_id, denied_id])
    assert seen == {allowed_id: (2, 2), denied_id: (2, 2)}, (
        f"(default, latest) per template after the owner's modify: {seen!r}")

if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
