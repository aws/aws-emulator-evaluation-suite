"""list-workflows-without-list-permission-denied-until-granted."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "list-workflows-without-list-permission-denied-until-granted"
GROUP = "permissions"
SERVICES = ["glue", "iam"]

_LABEL = {"Key": "sim2real", "Value": CHECK}
_OWN_WORKFLOWS = 3
_PAGE = 2
_MAX_PAGES = 1000


def _teardown(undo, *not_found: str):
    """A cleanup running ``undo()`` that returns only on the resource's own not-found codes."""

    def run_undo() -> None:
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] in not_found:
                return
            raise

    return run_undo


def _refused(call) -> tuple[str, str]:
    """The (code, message) AWS answered ``call`` with; a success raises, quoting the response."""
    try:
        answer = call()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"].get("Message", "")
    raise AssertionError(f"the call was expected to be refused but returned {answer!r}")


def _session_client(ctx, sts, role_arn: str):
    """A Glue client for a new session of ``role_arn`` and that session's ARN, retried while the trust settles."""
    session = ctx.unique_name("sim2real-lw-")[:64]
    delay = 1.0
    for attempt in range(10):
        try:
            creds = sts.assume_role(RoleArn=role_arn, RoleSessionName=session)
            break
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "AccessDenied" or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    keys = creds["Credentials"]
    glue = ctx.client("glue", creds={
        "aws_access_key_id": keys["AccessKeyId"],
        "aws_secret_access_key": keys["SecretAccessKey"],
        "aws_session_token": keys["SessionToken"],
    })
    return glue, creds["AssumedRoleUser"]["Arn"]


def _pages(glue, page_size: int, wanted: list[str]) -> list[list[str]]:
    """The pages ListWorkflows returns at ``page_size``, until every name in ``wanted`` or the last token is seen."""
    pages, token, seen = [], None, set()
    for _ in range(_MAX_PAGES):
        kw = {"MaxResults": page_size}
        if token:
            kw["NextToken"] = token
        answer = glue.list_workflows(**kw)
        pages.append(answer["Workflows"])
        seen.update(answer["Workflows"])
        token = answer.get("NextToken")
        if not token or seen.issuperset(wanted):
            return pages
    raise AssertionError(f"ListWorkflows still returned a NextToken after {_MAX_PAGES} pages")


@tags("axis:rejection", "cap:c3", "concern:negative-classes", "concern:representation",
      "plane:control")
def run(ctx) -> None:
    """A role with no Glue permission is denied glue:ListWorkflows; granted only that action, it pages
    the account's workflows at most MaxResults per page, finds its own, and is refused MaxResults 26.

    Reference: https://docs.aws.amazon.com/glue/latest/webapi/API_ListWorkflows.html
    """
    glue = ctx.client("glue")
    iam = ctx.client("iam")
    sts = ctx.client("sts")

    own = []
    for _ in range(_OWN_WORKFLOWS):
        name = ctx.unique_name("sim2real-xsvc-lw-")
        glue.create_workflow(Name=name, Description="sim2real list paging", Tags={"sim2real": CHECK})
        ctx.on_cleanup(_teardown(lambda n=name: glue.delete_workflow(Name=n), "EntityNotFoundException"))
        own.append(name)

    role = ctx.unique_name("sim2real-xsvc-lw-caller-")[:64]
    trust = {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{ctx.account}:root"},
        "Action": "sts:AssumeRole"}]}
    role_arn = iam.create_role(
        RoleName=role, AssumeRolePolicyDocument=json.dumps(trust), Tags=[_LABEL])["Role"]["Arn"]
    ctx.on_cleanup(_teardown(lambda: iam.delete_role(RoleName=role), "NoSuchEntity"))
    assert re.fullmatch(rf"arn:aws[a-z-]*:iam::{ctx.account}:role/{re.escape(role)}", role_arn), (
        f"CreateRole returned an ARN of unexpected form for role {role!r}"
    )

    denied_glue, session_arn = _session_client(ctx, sts, role_arn)
    # A just-issued session token can be unrecognised for a moment; that answer is retried.
    delay = 1.0
    for attempt in range(10):
        code, message = _refused(lambda: denied_glue.list_workflows(MaxResults=_PAGE))
        if code != "UnrecognizedClientException" or attempt == 9:
            break
        time.sleep(delay)
        delay = min(delay * 2, 16.0)
    assert (code, message) == (
        "AccessDeniedException",
        f"User: {session_arn} is not authorized to perform: glue:ListWorkflows "
        "because no identity-based policy allows the glue:ListWorkflows action",
    ), f"a caller with no policy was answered {code!r} {message!r}"

    policy = {"Version": "2012-10-17", "Statement": [
        {"Effect": "Allow", "Action": "glue:ListWorkflows", "Resource": "*"}]}
    iam.put_role_policy(RoleName=role, PolicyName="list-only", PolicyDocument=json.dumps(policy))
    ctx.on_cleanup(_teardown(
        lambda: iam.delete_role_policy(RoleName=role, PolicyName="list-only"), "NoSuchEntity"))

    # A new policy takes effect after IAM propagation; the first permitted call is retried.
    delay = 1.0
    for attempt in range(10):
        granted_glue, _ = _session_client(ctx, sts, role_arn)
        try:
            pages = _pages(granted_glue, _PAGE, own)
            break
        except ClientError as exc:
            settling = exc.response["Error"]["Code"] in ("AccessDeniedException", "UnrecognizedClientException")
            if not settling or attempt == 9:
                raise
        time.sleep(delay)
        delay = min(delay * 2, 16.0)

    sizes = [len(p) for p in pages]
    assert all(1 <= s <= _PAGE for s in sizes), (
        f"pages at MaxResults {_PAGE} held {sizes!r} names, each expected between 1 and {_PAGE}"
    )
    listed = [n for p in pages for n in p]
    assert len(listed) == len(set(listed)), f"a workflow name was repeated across pages: {sizes!r}"
    missing = [n for n in own if n not in listed]
    assert not missing, f"{len(missing)} of the caller's {_OWN_WORKFLOWS} workflows were on no page"
    assert len(pages) >= 2, f"{len(listed)} workflows at MaxResults {_PAGE} came back on {len(pages)} page(s)"

    at_limit = granted_glue.list_workflows(MaxResults=25)["Workflows"]
    assert 1 <= len(at_limit) <= 25, f"MaxResults 25 returned {len(at_limit)} names"
    code, message = _refused(lambda: granted_glue.list_workflows(MaxResults=26))
    assert (code, message) == (
        "ValidationException",
        "1 validation error detected: Value '26' at 'maxResults' failed to satisfy constraint: "
        "Member must have value less than or equal to 25",
    ), f"MaxResults 26 was answered {code!r} {message!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
