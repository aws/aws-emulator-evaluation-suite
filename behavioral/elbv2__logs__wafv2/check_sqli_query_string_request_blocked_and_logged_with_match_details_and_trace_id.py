"""sqli-query-string-request-blocked-and-logged-with-match-details-and-trace-id."""
from __future__ import annotations

import json
import re
import socket
import time
from urllib.parse import unquote

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "sqli-query-string-request-blocked-and-logged-with-match-details-and-trace-id"
GROUP = "waf-logging"
SERVICES = ["elbv2", "logs", "wafv2"]

_TAG = {"Key": "sim2real", "Value": "waf-sqli-log"}
# The documented ALB trace id: version 1, eight hex digits of epoch seconds, 24 hex digits.
_TRACE_ID = re.compile(r"^1-[0-9a-f]{8}-[0-9a-f]{24}$")
_COUNTRY = re.compile(r"^(?:[A-Z]{2}|-)$")
# A classic UNION-based injection, percent-encoded as a browser would send it.
_SQLI_QUERY = "id=1%20UNION%20SELECT%20username%2C%20password%20FROM%20users"
_BENIGN_QUERY = "id=42"


def _left(ctx, cap_s: float) -> float:
    """The wait a poll may spend: ``cap_s`` bounded by the runner's time left, with a floor."""
    left = ctx.time_left()
    return cap_s if left is None else max(5.0, min(cap_s, left - 10.0))


def _wait_for(ctx, read, done, *, timeout_s: float, what: str):
    """Read until ``done(result)``; raise naming the last result when the time runs out."""
    deadline = time.monotonic() + _left(ctx, timeout_s)
    last = None
    while True:
        last = read()
        if done(last):
            return last
        if time.monotonic() > deadline:
            raise AssertionError(f"{what}: not reached in time; last read {last!r}")
        time.sleep(2)


def _code(exc: ClientError) -> str:
    return exc.response.get("Error", {}).get("Code", "")


def _with_backoff(call, retry_codes: frozenset, *, attempts: int = 8):
    """Call, retrying only the named transient codes with exponential backoff (at most 8 tries)."""
    for i in range(attempts):
        try:
            return call()
        except ClientError as exc:
            if _code(exc) not in retry_codes or i == attempts - 1:
                raise
            time.sleep(min(2 ** i, 30))
    raise AssertionError("unreachable")


def _http_get(ctx, published_host: str, target: str, headers: list[tuple[str, str]]):
    """One HTTP/1.1 GET over a plain socket; ``(status, body)`` or ``(None, error)``."""
    lines = [f"GET {target} HTTP/1.1", f"Host: {published_host}"]
    lines += [f"{k}: {v}" for k, v in headers]
    raw = ("\r\n".join(lines) + "\r\nConnection: close\r\n\r\n").encode("ascii")
    try:
        with socket.create_connection(ctx.endpoint_host(published_host, 80), timeout=15) as s:
            s.sendall(raw)
            buf = b""
            while True:
                part = s.recv(65536)
                if not part:
                    break
                buf += part
    except OSError as exc:
        return None, repr(exc)
    head, _, body = buf.partition(b"\r\n\r\n")
    first = head.split(b"\r\n", 1)[0].split(b" ")
    status = int(first[1]) if len(first) > 1 and first[1].isdigit() else None
    return status, body.decode("utf-8", "replace")


def _records(logs, group: str, marker: str, since_ms: int) -> list[dict]:
    """Every WAF log record in ``group`` that mentions ``marker``, across all pages."""
    found: list[dict] = []
    args = {"logGroupName": group, "startTime": since_ms, "filterPattern": f'"{marker}"'}
    while True:
        try:
            page = logs.filter_log_events(**args)
        except ClientError as exc:
            if _code(exc) == "ResourceNotFoundException":
                return found
            raise
        found += [json.loads(e["message"]) for e in page.get("events", [])]
        token = page.get("nextToken")
        if not token:
            return found
        args["nextToken"] = token


def _drop_web_acl(waf, name: str, acl_id: str):
    def undo() -> None:
        for i in range(8):
            try:
                token = waf.get_web_acl(Name=name, Scope="REGIONAL", Id=acl_id)["LockToken"]
                waf.delete_web_acl(Name=name, Scope="REGIONAL", Id=acl_id, LockToken=token)
                return
            except ClientError as exc:
                if _code(exc) == "WAFNonexistentItemException":
                    return
                # The association and logging deletes settle after they return.
                if _code(exc) not in ("WAFAssociatedItemException", "WAFOptimisticLockException",
                                      "WAFUnavailableEntityException") or i == 7:
                    raise
                time.sleep(min(2 ** i, 30))

    return undo


def _drop_load_balancer(ctx, elb, ec2, lb_arn: str, sg_id: str):
    def undo() -> None:
        try:
            elb.delete_load_balancer(LoadBalancerArn=lb_arn)
        except ClientError as exc:
            if _code(exc) != "LoadBalancerNotFound":
                raise

        def gone():
            try:
                elb.describe_load_balancers(LoadBalancerArns=[lb_arn])
                return False
            except ClientError as exc:
                if _code(exc) == "LoadBalancerNotFound":
                    return True
                raise

        _wait_for(ctx, gone, bool, timeout_s=300, what="load balancer deleted")
        # The load balancer's interfaces leave its security group a while after it is gone.
        _wait_for(ctx, lambda: ec2.describe_network_interfaces(
            Filters=[{"Name": "group-id", "Values": [sg_id]}])["NetworkInterfaces"],
            lambda nis: nis == [], timeout_s=600, what="load balancer interfaces released")

    return undo


def _drop_security_group(ec2, sg_id: str):
    def undo() -> None:
        try:
            _with_backoff(lambda: ec2.delete_security_group(GroupId=sg_id),
                          frozenset({"DependencyViolation"}))
        except ClientError as exc:
            if _code(exc) != "InvalidGroup.NotFound":
                raise

    return undo


def _undo(call, *gone_codes: str):
    def undo() -> None:
        try:
            call()
        except ClientError as exc:
            if _code(exc) not in gone_codes:
                raise

    return undo


@tags(
    "axis:rejection",
    "cap:c7",
    "concern:data-plane",
    "concern:negative-classes",
    "concern:representation",
    "dp:endpoint",
    "plane:data",
)
def run(ctx) -> None:
    """A SQL-injection rule on the query string blocks the request at the ALB, and its log record
    names SQL_INJECTION at QUERY_STRING; every record carries country, HTTP/1.1 and the trace id.

    Reference: https://docs.aws.amazon.com/waf/latest/developerguide/logging-fields.html
    """
    waf = ctx.client("wafv2")
    logs = ctx.client("logs")
    elb = ctx.client("elbv2")
    ec2 = ctx.client("ec2")
    marker = ctx.unique_name("q")
    net = ctx.network()
    subnets = net.subnet_ids[:2]
    assert len(subnets) == 2, f"an ALB needs subnets in two zones; the network has {net.subnets!r}"

    group = ctx.unique_name("aws-waf-logs-sim2real-xsvc-")
    logs.create_log_group(logGroupName=group, tags={_TAG["Key"]: _TAG["Value"]})
    ctx.on_cleanup(_undo(lambda: logs.delete_log_group(logGroupName=group),
                         "ResourceNotFoundException"))
    group_arn = next(g["arn"] for g in logs.describe_log_groups(
        logGroupNamePrefix=group)["logGroups"] if g["logGroupName"] == group)
    group_arn = group_arn.removesuffix(":*")

    acl_name = ctx.unique_name("sim2real-xsvc-acl-")
    sqli_rule = f"sqli-{marker}"
    vis = {"SampledRequestsEnabled": False, "CloudWatchMetricsEnabled": False}
    acl = waf.create_web_acl(
        Name=acl_name, Scope="REGIONAL", DefaultAction={"Allow": {}}, Tags=[_TAG],
        VisibilityConfig=dict(vis, MetricName=acl_name.replace("-", "")),
        Rules=[{
            "Name": sqli_rule, "Priority": 0, "Action": {"Block": {}},
            "VisibilityConfig": dict(vis, MetricName=sqli_rule.replace("-", "")),
            "Statement": {"SqliMatchStatement": {
                "FieldToMatch": {"QueryString": {}},
                "TextTransformations": [{"Priority": 0, "Type": "URL_DECODE"}]}},
        }],
    )["Summary"]
    ctx.on_cleanup(_drop_web_acl(waf, acl_name, acl["Id"]))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:wafv2:{ctx.region}:\d{{12}}:regional/webacl/{acl_name}/[0-9a-f-]{{36}}",
        acl["ARN"]), f"web ACL ARN has an unexpected form: {acl['ARN']!r}"

    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-sg-"), VpcId=net.vpc_id,
        Description="sim2real waf sqli logging listener",
        TagSpecifications=[{"ResourceType": "security-group", "Tags": [_TAG]}])["GroupId"]
    ctx.on_cleanup(_drop_security_group(ec2, sg_id))
    assert re.fullmatch(r"sg-[0-9a-f]{8,17}", sg_id), f"security group id {sg_id!r}"
    ec2.authorize_security_group_ingress(GroupId=sg_id, IpPermissions=[{
        "IpProtocol": "tcp", "FromPort": 80, "ToPort": 80,
        "IpRanges": [{"CidrIp": c} for c in ctx.ingress_cidrs()]}])

    lb = elb.create_load_balancer(
        Name=ctx.unique_name("sim2real-xsvc-"), Subnets=subnets, SecurityGroups=[sg_id],
        Scheme="internet-facing", Type="application", IpAddressType="ipv4",
        Tags=[_TAG])["LoadBalancers"][0]
    lb_arn = lb["LoadBalancerArn"]
    ctx.on_cleanup(_drop_load_balancer(ctx, elb, ec2, lb_arn, sg_id))
    assert re.fullmatch(
        rf"arn:aws[a-z-]*:elasticloadbalancing:{ctx.region}:\d{{12}}:loadbalancer/app/[^/]+/"
        r"[0-9a-f]{16}", lb_arn), f"load balancer ARN has an unexpected form: {lb_arn!r}"
    lb = _wait_for(ctx, lambda: elb.describe_load_balancers(
        LoadBalancerArns=[lb_arn])["LoadBalancers"][0],
        lambda d: d["State"]["Code"] != "provisioning", timeout_s=600,
        what="load balancer leaving provisioning")
    assert lb["State"]["Code"] == "active", f"load balancer state is {lb['State']!r}"
    dns = lb["DNSName"]

    origin_body = f"origin {marker}"
    listener = elb.create_listener(
        LoadBalancerArn=lb_arn, Protocol="HTTP", Port=80,
        DefaultActions=[{"Type": "fixed-response", "FixedResponseConfig": {
            "StatusCode": "200", "ContentType": "text/plain", "MessageBody": origin_body}}],
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(_undo(lambda: elb.delete_listener(ListenerArn=listener), "ListenerNotFound"))

    waf.put_logging_configuration(LoggingConfiguration={
        "ResourceArn": acl["ARN"], "LogDestinationConfigs": [group_arn]})
    ctx.on_cleanup(_undo(lambda: waf.delete_logging_configuration(ResourceArn=acl["ARN"]),
                         "WAFNonexistentItemException"))
    # A just-active load balancer can briefly read as unavailable to WAF.
    _with_backoff(lambda: waf.associate_web_acl(WebACLArn=acl["ARN"], ResourceArn=lb_arn),
                  frozenset({"WAFUnavailableEntityException"}))
    ctx.on_cleanup(_undo(lambda: waf.disassociate_web_acl(ResourceArn=lb_arn),
                         "WAFNonexistentItemException"))
    bound = waf.get_web_acl_for_resource(ResourceArn=lb_arn)["WebACL"]["ARN"]
    assert bound == acl["ARN"], f"the load balancer reads web ACL {bound!r}, expected {acl['ARN']!r}"

    agent = [("User-Agent", f"probe/{marker}")]
    rounds = {"ok": 0, "n": 0}

    def _enforced():
        rounds["n"] += 1
        allow = _http_get(ctx, dns, f"/{marker}/warm-{rounds['n']}?{_BENIGN_QUERY}", agent)
        block = _http_get(ctx, dns, f"/{marker}/warm-{rounds['n']}?{_SQLI_QUERY}", agent)
        good = allow == (200, origin_body) and block[0] == 403
        rounds["ok"] = rounds["ok"] + 1 if good else 0
        return rounds["ok"], allow, block

    # Every load balancer node enforces the association once three rounds in a row agree.
    _wait_for(ctx, _enforced, lambda r: r[0] >= 3, timeout_s=600,
              what="the web ACL enforced on the load balancer")

    since_ms = int(time.time() * 1000) - 120_000
    allow_uri, block_uri = f"/{marker}/allowed", f"/{marker}/injected"
    allowed = _http_get(ctx, dns, f"{allow_uri}?{_BENIGN_QUERY}", agent)
    blocked = _http_get(ctx, dns, f"{block_uri}?{_SQLI_QUERY}", agent)
    assert allowed == (200, origin_body), (
        f"the benign query returned {allowed!r}, expected (200, {origin_body!r})")
    assert blocked[0] == 403, f"the injected query returned {blocked!r}, expected status 403"
    assert origin_body not in blocked[1], f"the blocked request reached the listener: {blocked!r}"

    def _graded():
        recs = _records(logs, group, marker, since_ms)
        return {u: [r for r in recs if r.get("httpRequest", {}).get("uri") == u]
                for u in (allow_uri, block_uri)}

    got = _wait_for(ctx, _graded, lambda g: all(g.values()), timeout_s=600,
                    what=f"log records for both graded requests in {group}")
    for uri, recs in got.items():
        assert len(recs) == 1, f"{uri!r} was logged {len(recs)} times, expected once"
    allow_rec, block_rec = got[allow_uri][0], got[block_uri][0]

    assert (block_rec["action"], block_rec["terminatingRuleId"],
            block_rec["terminatingRuleType"]) == ("BLOCK", sqli_rule, "REGULAR"), (
        f"blocked record terminates as {block_rec['action']!r}/"
        f"{block_rec['terminatingRuleId']!r}/{block_rec['terminatingRuleType']!r}, expected "
        f"BLOCK/{sqli_rule!r}/REGULAR")
    details = block_rec.get("terminatingRuleMatchDetails")
    assert isinstance(details, list) and len(details) == 1, (
        f"blocked record terminatingRuleMatchDetails is {details!r}, expected one entry")
    detail = details[0]
    assert (detail.get("conditionType"), detail.get("location")) == (
        "SQL_INJECTION", "QUERY_STRING"), (
        f"match detail is {detail!r}, expected conditionType SQL_INJECTION at QUERY_STRING")
    matched = detail.get("matchedData")
    decoded = unquote(_SQLI_QUERY).lower()
    assert isinstance(matched, list) and matched and all(
        isinstance(t, str) and t.lower() in decoded for t in matched), (
        f"matchedData {matched!r} should be non-empty tokens of the decoded query {decoded!r}")

    assert (allow_rec["action"], allow_rec["terminatingRuleId"]) == ("ALLOW", "Default_Action"), (
        f"benign record terminates as {allow_rec['action']!r}/{allow_rec['terminatingRuleId']!r}, "
        f"expected ALLOW/Default_Action")
    assert not allow_rec.get("terminatingRuleMatchDetails"), (
        f"benign record carries match details {allow_rec.get('terminatingRuleMatchDetails')!r}")

    for label, rec, query in (("benign", allow_rec, _BENIGN_QUERY),
                              ("blocked", block_rec, _SQLI_QUERY)):
        assert rec["webaclId"] == acl["ARN"], f"{label} record webaclId is {rec['webaclId']!r}"
        assert rec["httpSourceName"] == "ALB", (
            f"{label} record httpSourceName is {rec['httpSourceName']!r}, expected 'ALB'")
        req = rec["httpRequest"]
        assert req["args"] == query, f"{label} record args is {req['args']!r}, expected {query!r}"
        assert req["httpMethod"] == "GET", f"{label} record method is {req['httpMethod']!r}"
        assert _COUNTRY.fullmatch(str(req.get("country"))), (
            f"{label} record country is {req.get('country')!r}, expected a two-letter code or '-'")
        assert req.get("httpVersion") == "HTTP/1.1", (
            f"{label} record httpVersion is {req.get('httpVersion')!r}, expected 'HTTP/1.1'")
        assert _TRACE_ID.fullmatch(str(req.get("requestId"))), (
            f"{label} record requestId is {req.get('requestId')!r}, expected the ALB trace id form "
            f"1-<8 hex>-<24 hex>")
    assert allow_rec["httpRequest"]["requestId"] != block_rec["httpRequest"]["requestId"], (
        "two separate requests were logged with the same requestId")
    assert allow_rec["httpRequest"]["country"] == block_rec["httpRequest"]["country"], (
        "two requests from one host were logged with different countries: "
        f"{allow_rec['httpRequest']['country']!r} and {block_rec['httpRequest']['country']!r}")


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
