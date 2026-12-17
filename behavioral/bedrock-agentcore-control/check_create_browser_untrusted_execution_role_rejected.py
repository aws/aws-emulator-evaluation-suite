"""create-browser-untrusted-execution-role-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-browser-untrusted-execution-role-rejected"
GROUP = "validation"
SERVICES = ["bedrock-agentcore-control"]

_CUSTOM_BROWSER_ID = re.compile(r"^[a-zA-Z][a-zA-Z0-9_]{0,47}-[a-zA-Z0-9]{10}$")
_ROLE_REFUSAL = "role validation failed"


def _trust(ctx, service):
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"Service": service}, "Action": "sts:AssumeRole",
        "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
    }]})


def _ignoring(undo, *gone_codes):
    """A cleanup that tolerates only the resource's own not-found codes."""

    def go():
        try:
            undo()
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in gone_codes:
                raise

    return go


def _drop_browser(control, browser_id):
    def go():
        try:
            control.delete_browser(browserId=browser_id)
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        deadline = time.monotonic() + 180
        while time.monotonic() < deadline:
            try:
                control.get_browser(browserId=browser_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            time.sleep(2)
        raise AssertionError("the browser was still readable 180 s after its delete")

    return go


def _role_refused(code, message, role_arn):
    """True when CreateBrowser refused the request for its execution role."""
    return code == "ValidationException" and _ROLE_REFUSAL in message and role_arn in message


def _browser_names(control):
    names, token = set(), None
    for _ in range(30):
        page = control.list_browsers(type="CUSTOM", **({"nextToken": token} if token else {}))
        names.update(b.get("name") for b in page.get("browserSummaries", []))
        token = page.get("nextToken")
        if not token:
            return names
    raise AssertionError("ListBrowsers did not finish within 30 pages")


@tags("axis:rejection", "cap:c1", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBrowser refuses an execution role whose trust policy does not admit the service and
    creates nothing; once the trust policy admits it, the identical request succeeds.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore/latest/APIReference/API_CreateBrowser.html
    """
    iam = ctx.client("iam")
    control = ctx.client("bedrock-agentcore-control")
    role_name = ctx.unique_name("sim2real-brrole-")
    role_arn = iam.create_role(
        RoleName=role_name, AssumeRolePolicyDocument=_trust(ctx, "lambda.amazonaws.com"),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(_ignoring(lambda: iam.delete_role(RoleName=role_name), "NoSuchEntity"))

    browser_name = "".join(c if c.isalnum() else "_" for c in ctx.unique_name("sim2real_trust_"))[:44]
    request = {
        "name": browser_name, "executionRoleArn": role_arn,
        "networkConfiguration": {"networkMode": "PUBLIC"}, "tags": {"sim2real": CHECK},
    }

    try:
        accepted = control.create_browser(**request)
    except ClientError as exc:
        refused = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
    else:
        ctx.on_cleanup(_drop_browser(control, accepted["browserId"]))
        raise AssertionError("CreateBrowser accepted a role whose trust policy names only Lambda")
    assert _role_refused(*refused, role_arn), (
        f"CreateBrowser with a Lambda-only trusted role answered {refused[0]!r} with a message "
        f"that {'names' if role_arn in refused[1] else 'omits'} the role, expected "
        f"'ValidationException' naming the role and {_ROLE_REFUSAL!r}"
    )
    assert browser_name not in _browser_names(control), (
        f"the refused CreateBrowser still left a browser named {browser_name!r}"
    )

    iam.update_assume_role_policy(
        RoleName=role_name, PolicyDocument=_trust(ctx, "bedrock-agentcore.amazonaws.com"))
    created = None
    for attempt in range(10):
        try:
            created = control.create_browser(**request)
            break
        except ClientError as exc:
            # the corrected trust policy takes a moment to become effective
            again = (exc.response["Error"]["Code"], exc.response["Error"].get("Message", ""))
            if not _role_refused(*again, role_arn) or attempt == 9:
                raise
            time.sleep(min(2.0 * 2 ** attempt, 20.0))
    browser_id = created["browserId"]
    ctx.on_cleanup(_drop_browser(control, browser_id))
    assert _CUSTOM_BROWSER_ID.match(browser_id), (
        f"CreateBrowser returned a {len(browser_id)}-character browserId outside the custom-browser id pattern"
    )

    deadline = time.monotonic() + 120
    while True:
        got = control.get_browser(browserId=browser_id)
        if got["status"] != "CREATING" or time.monotonic() > deadline:
            break
        time.sleep(2)
    assert got["status"] == "READY", f"the browser with the corrected role settled at {got['status']!r}"
    assert got["executionRoleArn"] == role_arn, (
        "GetBrowser names a different execution role than the one the request carried"
    )
    assert got["name"] == browser_name, f"GetBrowser names {got['name']!r}, expected {browser_name!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
