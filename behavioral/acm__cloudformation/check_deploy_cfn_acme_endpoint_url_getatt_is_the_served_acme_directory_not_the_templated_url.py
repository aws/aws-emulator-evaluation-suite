"""deploy-cfn-acme-endpoint-url-getatt-is-the-served-acme-directory-not-the-templated-url."""
from __future__ import annotations

import json
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "deploy-cfn-acme-endpoint-url-getatt-is-the-served-acme-directory-not-the-templated-url"
GROUP = "deploy"
SERVICES = ["acm", "cloudformation"]

# ---- CloudFormation helpers ----

_TERMINAL = frozenset({
    "CREATE_COMPLETE", "CREATE_FAILED", "ROLLBACK_COMPLETE", "ROLLBACK_FAILED",
    "DELETE_COMPLETE", "DELETE_FAILED", "UPDATE_COMPLETE", "UPDATE_ROLLBACK_COMPLETE",
    "UPDATE_FAILED", "UPDATE_ROLLBACK_FAILED", "IMPORT_COMPLETE", "IMPORT_ROLLBACK_COMPLETE",
    "IMPORT_ROLLBACK_FAILED",
})
_DELETE_BUDGET_S = 600.0  # per stack, sized to fit the suite's cleanup budget


def paginate(client, op, key, **kw):
    """Every item under ``key`` across all pages of ``op``; presence and absence read every page.

    A ``key`` the operation's output does not declare fails instead of reading as [].
    """
    model = client.meta.service_model.operation_model(client.meta.method_to_api_mapping[op])
    assert key in model.output_shape.members, f"{op} output has no member {key!r}"
    return [x for page in client.get_paginator(op).paginate(**kw) for x in page.get(key, [])]


def wait_stack(cf, stack_id, terminal=_TERMINAL, timeout_s=300.0):
    """Poll DescribeStacks by StackId every 2 s until a status in ``terminal``; return it.

    Every error propagates: no ClientError ever stands for "done" or "gone".
    """
    deadline = time.monotonic() + timeout_s
    while True:
        status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
        if status in terminal:
            return status
        if time.monotonic() > deadline:
            raise AssertionError(f"stack {stack_id} still {status!r} after {timeout_s:.0f}s")
        time.sleep(2)


def delete_stack(cf, stack_id):
    """Delete by StackId within one deadline; raise unless DELETE_COMPLETE. Safe to call twice.

    A stack still creating or updating is first waited out; a failure names each resource's reason.
    """
    deadline = time.monotonic() + _DELETE_BUDGET_S
    status = cf.describe_stacks(StackName=stack_id)["Stacks"][0]["StackStatus"]
    if status == "DELETE_COMPLETE":
        return
    if status.endswith("_IN_PROGRESS") and status not in ("DELETE_IN_PROGRESS",
                                                          "REVIEW_IN_PROGRESS"):
        wait_stack(cf, stack_id, _TERMINAL, deadline - time.monotonic())
    cf.delete_stack(StackName=stack_id)
    status = wait_stack(cf, stack_id, {"DELETE_COMPLETE", "DELETE_FAILED"},
                        deadline - time.monotonic())
    if status != "DELETE_COMPLETE":
        events = stack_events(cf, stack_id)
        starts = [i for i, e in enumerate(events) if e.get("PhysicalResourceId") == stack_id
                  and e["ResourceStatus"] == "DELETE_IN_PROGRESS"]
        failed = [(e["LogicalResourceId"], e.get("ResourceStatusReason"))
                  for e in events[starts[-1] if starts else 0:]
                  if e["ResourceStatus"] == "DELETE_FAILED"]
        raise AssertionError(f"stack {stack_id} delete ended {status!r}: {failed!r}")


def until_raises(fn, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until it raises a ClientError (an eventually consistent delete).

    Grade the error afterwards with expect_error; a success past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            result = fn()
        except ClientError:
            return
        if time.monotonic() > deadline:
            raise AssertionError(f"still answering after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def until(fn, done, timeout_s=90.0):
    """Poll ``fn()`` every 2 s until ``done(result)`` (an eventually consistent list); return it.

    Assert on the result afterwards; a result never done past the deadline fails.
    """
    deadline = time.monotonic() + timeout_s
    while True:
        result = fn()
        if done(result):
            return result
        if time.monotonic() > deadline:
            raise AssertionError(f"not settled after {timeout_s:.0f}s: {result!r}")
        time.sleep(2)


def delete_stack_named(cf, name, stack_id=None):
    """delete_stack by ``stack_id``, else by the StackId DescribeStacks(StackName=name) returns.

    A ``name`` CloudFormation never accepted ("does not exist") is nothing to delete; the
    client's own ``ClientError`` keeps the helper free of imports.
    """
    if stack_id is None:
        try:
            stack_id = cf.describe_stacks(StackName=name)["Stacks"][0]["StackId"]
        except cf.exceptions.ClientError as exc:
            err = exc.response["Error"]
            if (err.get("Code"), err.get("Message")) == (
                    "ValidationError", f"Stack with id {name} does not exist"):
                return
            raise
    delete_stack(cf, stack_id)


def create_stack(ctx, cf, name, template, **kw):
    """CreateStack tagged sim2real=<name> (propagates to every taggable resource); cleanup first.

    ``name`` comes from ctx.unique_name("sim2real-..."), so the tag value is unique per run. The
    cleanup is registered before the call: a stack AWS accepted is deleted even if the call raises.
    """
    created = {}
    ctx.on_cleanup(lambda: delete_stack_named(cf, name, created.get("StackId")))
    created["StackId"] = cf.create_stack(
        StackName=name, TemplateBody=template, Tags=[{"Key": "sim2real", "Value": name}], **kw
    )["StackId"]
    return created["StackId"]


def stack_outputs(cf, stack_id):
    """The stack's Outputs as {OutputKey: OutputValue}."""
    stack = cf.describe_stacks(StackName=stack_id)["Stacks"][0]
    return {o["OutputKey"]: o["OutputValue"] for o in stack.get("Outputs", [])}


def stack_events(cf, stack_id):
    """Every DescribeStackEvents row of the stack, oldest first."""
    return paginate(cf, "describe_stack_events", "StackEvents", StackName=stack_id)[::-1]


def decisive_rows(events, *logical_ids):
    """``(logical id, status)`` of each non-IN_PROGRESS row, oldest first (subsequence asserts)."""
    return [
        (e["LogicalResourceId"], e["ResourceStatus"]) for e in events
        if not e["ResourceStatus"].endswith("_IN_PROGRESS")
        and (not logical_ids or e["LogicalResourceId"] in logical_ids)
    ]


# ---- Check-specific: the template, then run(). ----

# A test-domain URL the template writes into the read-only property; it is never dialed.
_TEMPLATED_URL = "https://acme.example.com/directory"
# RFC 8555 section 7.1.1: the directory members a server must publish.
_DIRECTORY_KEYS = ("keyChange", "newAccount", "newNonce", "newOrder", "revokeCert")


def _template(owner):
    """One ACME endpoint tagged with ``owner`` whose template also sets EndpointUrl."""
    return json.dumps({
        "AWSTemplateFormatVersion": "2010-09-09",
        "Resources": {"Endpoint": {
            "Type": "AWS::CertificateManager::AcmeEndpoint",
            "Properties": {
                "AuthorizationBehavior": "PRE_APPROVED",
                "CertificateAuthority": {
                    "PublicCertificateAuthority": {"AllowedKeyAlgorithms": ["EC_secp384r1"]}},
                "Contact": "NOT_REQUIRED",
                "EndpointUrl": _TEMPLATED_URL,
                "Tags": [{"Key": "sim2real-owner", "Value": owner}],
            },
        }},
        "Outputs": {
            "EndpointArn": {"Value": {"Fn::GetAtt": ["Endpoint", "AcmeEndpointArn"]}},
            "EndpointUrl": {"Value": {"Fn::GetAtt": ["Endpoint", "EndpointUrl"]}},
        },
    })


def _get(ctx, url):
    """One HTTPS GET of a published URL: (status, content type, body); an HTTP error is a value."""
    target, route = ctx.endpoint_route(url)
    request = urllib.request.Request(target, headers=route)
    try:
        with urllib.request.urlopen(request, timeout=20, context=_tls(ctx)) as resp:
            return resp.status, resp.headers.get("Content-Type", ""), resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, exc.headers.get("Content-Type", ""), exc.read()


def _tls(ctx):
    """An SSL context honouring ``ctx.http_verify`` (True, False or a CA bundle path)."""
    verify = ctx.http_verify
    if verify is False:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    if isinstance(verify, str):
        return ssl.create_default_context(cafile=verify)
    return ssl.create_default_context()


def _listed_url(acm, arn):
    """The EndpointUrl ListAcmeEndpoints reports for ``arn``, or None while it is not listed."""
    for ep in paginate(acm, "list_acme_endpoints", "AcmeEndpoints"):
        if ep["AcmeEndpointArn"] == arn:
            return ep["EndpointUrl"]
    return None


def _expect_error(fn, code, prefix, suffix):
    """Assert ``fn()`` is refused with ``code``, its message opening ``prefix`` and closing ``suffix``."""
    try:
        result = fn()
    except ClientError as exc:
        error = exc.response["Error"]
        assert error.get("Code") == code, f"expected {code!r}, got {error.get('Code')!r}"
        message = error.get("Message") or ""
        assert message.startswith(prefix) and message.endswith(suffix), (
            f"expected a message {prefix!r}...{suffix!r}, got {message!r}"
        )
        return
    raise AssertionError(f"expected {code} but the call succeeded: {result!r}")


@tags("axis:happy-path", "cap:c1", "concern:data-plane", "concern:deploy", "concern:representation",
      "dp:endpoint", "plane:control", "plane:data")
def run(ctx) -> None:
    """GetAtt EndpointUrl of an AcmeEndpoint is the ACME directory ACM serves, not a templated URL.

    It equals what ACM describes and lists, serves the RFC 8555 map over HTTPS, and 404s once deleted.
    Reference: https://docs.aws.amazon.com/acm/latest/userguide/acm-acme-endpoints.html
    """
    cf = ctx.client("cloudformation")
    acm = ctx.client("acm")
    stack = ctx.unique_name("sim2real-xsvc-acmeep-url-")

    stack_id = create_stack(ctx, cf, stack, _template(stack))
    status = wait_stack(cf, stack_id)
    assert status == "CREATE_COMPLETE", (
        f"stack ended {status!r}: {decisive_rows(stack_events(cf, stack_id))!r}"
    )
    out = stack_outputs(cf, stack_id)
    arn, url = out["EndpointArn"], out["EndpointUrl"]
    assert url != _TEMPLATED_URL, "GetAtt EndpointUrl returned the URL the template set"

    described = until(lambda: acm.describe_acme_endpoint(AcmeEndpointArn=arn)["AcmeEndpoint"],
                      lambda ep: ep["Status"] != "CREATING", timeout_s=240.0)
    assert (described["Status"], described["EndpointUrl"] == url) == ("ACTIVE", True), (
        f"DescribeAcmeEndpoint reads Status {described['Status']!r}; "
        f"its EndpointUrl equals GetAtt EndpointUrl: {described['EndpointUrl'] == url!r}"
    )
    listed = until(lambda: _listed_url(acm, arn), lambda u: u is not None)
    assert listed == url, "ListAcmeEndpoints reports another EndpointUrl than GetAtt EndpointUrl"
    assert not (p := ctx.published_url_mismatch(url, labels=(ctx.region,))), p

    # The published URL is what an ACME client is given: it must answer with the directory.
    code, content_type, body = _get(ctx, url)
    assert (code, content_type.split(";")[0].strip()) == (200, "application/json"), (
        f"GET of the directory URL answered {code} {content_type!r}: {body[:200]!r}"
    )
    directory = json.loads(body)
    missing = [k for k in _DIRECTORY_KEYS if k not in directory]
    assert missing == [], f"the directory lacks {missing!r}; it has {sorted(directory)!r}"
    host = urllib.parse.urlsplit(url).hostname
    hosts = {k: urllib.parse.urlsplit(directory[k]).hostname for k in _DIRECTORY_KEYS}
    assert set(hosts.values()) == {host}, f"directory resources sit on other hosts: {hosts!r}"

    delete_stack(cf, stack_id)
    until_raises(lambda: acm.describe_acme_endpoint(AcmeEndpointArn=arn), timeout_s=180.0)
    not_found = ("ResourceNotFoundException", "Could not find ACME endpoint ", f"{arn}.")
    _expect_error(lambda: acm.describe_acme_endpoint(AcmeEndpointArn=arn), *not_found)
    # The deleted endpoint's directory stops being served.
    gone = until(lambda: _get(ctx, url), lambda r: r[0] != 200, timeout_s=120.0)
    assert gone[0] == 404, f"GET of the deleted directory answered {gone[0]} {gone[1]!r}"


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
