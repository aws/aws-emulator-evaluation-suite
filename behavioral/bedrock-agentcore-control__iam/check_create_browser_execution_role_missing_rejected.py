"""create-browser-execution-role-missing-rejected."""
from __future__ import annotations

import json
import re
import time

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "create-browser-execution-role-missing-rejected"
GROUP = "permission-chain"
SERVICES = ["bedrock-agentcore-control", "iam"]


def _refused(fn, on_accept):
    """(code, message) of the refusal ``fn`` raises; an acceptance is cleaned up and fails."""
    try:
        resp = fn()
    except ClientError as exc:
        return exc.response["Error"]["Code"], exc.response["Error"]["Message"]
    on_accept(resp)
    raise AssertionError(f"CreateBrowser was expected to be refused but returned {resp.get('status')!r}")


def _retire_browser(bac, browser_id):
    """Delete the browser and wait until it is gone, so its execution role outlives it."""
    deadline = time.monotonic() + 300
    deleted = False
    while True:
        try:
            status = bac.get_browser(browserId=browser_id)["status"]
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            raise
        if status == "DELETED":
            return
        if not deleted and status in ("READY", "CREATE_FAILED", "DELETE_FAILED"):
            try:
                bac.delete_browser(browserId=browser_id)
            except ClientError as exc:
                if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                    return
                raise
            deleted = True
        if time.monotonic() > deadline:
            raise AssertionError(f"browser still present in status {status!r} after 300 s")
        time.sleep(2)


def _custom_browser_names(bac):
    names, token = [], None
    while True:
        kwargs = {"type": "CUSTOM"}
        if token:
            kwargs["nextToken"] = token
        page = bac.list_browsers(**kwargs)
        names.extend(b["name"] for b in page["browserSummaries"])
        token = page.get("nextToken")
        if not token:
            return names


@tags("axis:rejection", "cap:c7", "concern:negative-classes", "plane:control")
def run(ctx) -> None:
    """CreateBrowser refuses an executionRoleArn naming a role that does not exist and creates
    no browser; once that role exists and trusts AgentCore the identical request succeeds.

    Reference: https://docs.aws.amazon.com/bedrock-agentcore-control/latest/APIReference/API_CreateBrowser.html
    """
    iam = ctx.client("iam")
    bac = ctx.client("bedrock-agentcore-control")
    partition = ctx.client("sts").get_caller_identity()["Arn"].split(":")[1]

    role_name = ctx.unique_name("sim2real-xsvc-brrole-")
    role_arn = f"arn:{partition}:iam::{ctx.account}:role/{role_name}"
    name = re.sub(r"[^A-Za-z0-9_]", "_", ctx.unique_name("sim2real_xsvc_br_"))[:48]

    def create():
        return bac.create_browser(
            name=name, executionRoleArn=role_arn,
            networkConfiguration={"networkMode": "PUBLIC"}, tags={"sim2real": CHECK},
        )

    def adopt(resp):
        ctx.on_cleanup(lambda bid=resp["browserId"]: _retire_browser(bac, bid))

    not_assumable = (
        f"Browser role validation failed for '{role_arn}'. Please verify that the role exists "
        "and its trust policy allows assumption by this service"
    )
    got = _refused(create, adopt)
    assert got == ("ValidationException", not_assumable), (
        f"CreateBrowser naming a role that does not exist returned {got!r}, "
        f"expected ValidationException with the role validation message"
    )
    listed = _custom_browser_names(bac)
    assert name not in listed, "a browser with the refused request's name was created anyway"

    made = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"Service": "bedrock-agentcore.amazonaws.com"},
                "Action": "sts:AssumeRole",
                "Condition": {"StringEquals": {"aws:SourceAccount": ctx.account}},
            }],
        }),
        Tags=[{"Key": "sim2real", "Value": CHECK}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))
    assert made == role_arn, "IAM created the role under an ARN other than the one the request named"

    created = None
    delay = 1.0
    for attempt in range(10):
        try:
            created = create()
            break
        except ClientError as exc:
            err = exc.response["Error"]
            # A new role takes a moment to become assumable by the service.
            if (err["Code"], err["Message"]) != ("ValidationException", not_assumable) or attempt == 9:
                raise
            time.sleep(delay)
            delay = min(delay * 2, 8.0)
    browser_id = created["browserId"]
    ctx.on_cleanup(lambda: _retire_browser(bac, browser_id))

    deadline = time.monotonic() + 300
    while True:
        browser = bac.get_browser(browserId=browser_id)
        if browser["status"] == "READY":
            break
        assert time.monotonic() < deadline, (
            f"browser still {browser['status']!r} after 300 s: {browser.get('failureReason')!r}"
        )
        time.sleep(2)
    assert browser["executionRoleArn"] == role_arn, "the browser does not carry the execution role it was given"
    assert browser["name"] == name, f"browser name read back as {browser['name']!r}, expected {name!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main
    main(run)
