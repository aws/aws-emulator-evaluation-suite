"""xsvc-elbv2-2-alb-cognito-login-session-forwards-es256-signed-oidc-claims-to-the-target."""
from __future__ import annotations

import base64
import datetime
import http.client
import io
import json
import os
import shutil
import socket
import ssl
import tempfile
import time
import urllib.parse
import urllib.request
import uuid
import zipfile

from botocore.exceptions import ClientError

from behavioral_harness import tags

CHECK = "xsvc-elbv2-2-alb-cognito-login-session-forwards-es256-signed-oidc-claims-to-the-target"
GROUP = "data-plane"
SERVICES = ["cognito-idp", "elbv2"]

_TAG_VALUE = CHECK[:250]
_SCOPE = "openid email"
_SESSION_COOKIE = "AWSELBAuthSessionCookie"
#: The Cognito hosted-UI hostname is a per-domain DNS record, and the VPC resolver caches an
#: NXDOMAIN for the zone's negative TTL (900 s, the SOA minimum). A lookup
#: that lands before the record exists therefore fails for up to fifteen minutes, so resolution
#: failures are retried for longer than that.
_HOSTED_UI_DNS_TIMEOUT_S = 960


# cap is deliberately UNauthored: no value in the closed vocabulary describes a load balancer
# completing an OIDC code exchange.
@tags(
    "axis:happy-path",
    "concern:data-plane",
    "concern:e2e",
    "concern:negative-classes",
    "dp:endpoint",
    "plane:data",
    "cap:c1",
    "cap:c5",
)
def run(ctx) -> None:
    """A hosted-UI sign-in behind an ALB authenticate-cognito rule yields a session cookie whose replay
    reaches the target with the user's sub and an ES256 x-amzn-oidc-data JWT signed by this load
    balancer, while an allow rule forwards no oidc headers and a tampered cookie is sent to login."""
    cog = ctx.client("cognito-idp")
    acm = ctx.client("acm")
    elb = ctx.client("elbv2")
    ec2 = ctx.client("ec2")
    iam = ctx.client("iam")
    lam = ctx.client("lambda")

    uid = ctx.unique_name("s2r-xsvc-e2a-")
    host = f"{uid}.example.com"
    marker = f"sim2real-xsvc-echo-{uid}"

    # --- the certificate the HTTPS listener needs, minted here and imported ---
    root, root_key = _root_ca(f"root-{uid}")
    leaf, leaf_key = _leaf(host, [host], f"root-{uid}", root_key)
    cert_arn = _retry_throttle(lambda: acm.import_certificate(
        Certificate=_pem(leaf), PrivateKey=_key_pem(leaf_key), CertificateChain=_pem(root),
        Tags=[{"Key": "sim2real:managed", "Value": "true"},
              {"Key": "sim2real", "Value": _TAG_VALUE}]))["CertificateArn"]
    ctx.on_cleanup(lambda: _delete_certificate(acm, cert_arn))

    vpc_id, subnet_ids, sg_id = _public_vpc(ctx, ec2)

    lb = elb.create_load_balancer(
        Name=ctx.unique_name("s2r-e2a-")[:32].rstrip("-"), Subnets=subnet_ids,
        SecurityGroups=[sg_id], Scheme="internet-facing", Type="application",
        Tags=[{"Key": "sim2real:managed", "Value": "true"},
              {"Key": "sim2real", "Value": _TAG_VALUE}])["LoadBalancers"][0]
    lb_arn, lb_dns = lb["LoadBalancerArn"], lb["DNSName"]
    lb_addr = ctx.endpoint_host(lb_dns, 443)
    ctx.on_cleanup(lambda: _delete_load_balancer(elb, lb_arn))

    # --- the user pool, its hosted-UI domain, app client and one confirmed user ---
    pool = cog.create_user_pool(
        PoolName=ctx.unique_name("sim2real-xsvc-e2a-pool-"),
        UsernameAttributes=["email"],
        UserPoolTags={"sim2real:managed": "true", "sim2real:prefix": "sim2real-xsvc"},
    )["UserPool"]
    pool_id, pool_arn = pool["Id"], pool["Arn"]
    ctx.on_cleanup(lambda _p=pool_id: _delete_user_pool(cog, _p))

    domain_prefix = ctx.unique_name("sim2real-xsvc-e2a-")[:63].rstrip("-").lower()
    cog.create_user_pool_domain(Domain=domain_prefix, UserPoolId=pool_id, ManagedLoginVersion=1)
    ctx.on_cleanup(
        lambda _d=domain_prefix, _p=pool_id: cog.delete_user_pool_domain(
            Domain=_d, UserPoolId=_p)
    )

    callback = f"https://{host}/oauth2/idpresponse"
    client = cog.create_user_pool_client(
        UserPoolId=pool_id, ClientName=ctx.unique_name("sim2real-xsvc-e2a-client-"),
        GenerateSecret=True, AllowedOAuthFlows=["code"],
        AllowedOAuthFlowsUserPoolClient=True, AllowedOAuthScopes=_SCOPE.split(),
        CallbackURLs=[callback], SupportedIdentityProviders=["COGNITO"],
    )["UserPoolClient"]
    client_id = client["ClientId"]
    ctx.on_cleanup(
        lambda _p=pool_id, _c=client_id: cog.delete_user_pool_client(UserPoolId=_p, ClientId=_c)
    )

    email = f"{uid}@example.com"
    password = f"Aa1!{uuid.uuid4().hex}"
    cog.admin_create_user(
        UserPoolId=pool_id, Username=email, MessageAction="SUPPRESS",
        UserAttributes=[{"Name": "email", "Value": email},
                        {"Name": "email_verified", "Value": "true"}])
    ctx.on_cleanup(lambda: cog.admin_delete_user(UserPoolId=pool_id, Username=email))
    cog.admin_set_user_password(UserPoolId=pool_id, Username=email, Password=password,
                                Permanent=True)
    user = cog.admin_get_user(UserPoolId=pool_id, Username=email)
    attrs = {a["Name"]: a["Value"] for a in user["UserAttributes"]}
    sub = attrs.get("sub")
    assert sub, f"AdminGetUser must report a sub attribute, got {sorted(attrs)!r}"
    assert user.get("UserStatus") == "CONFIRMED", (
        f"a permanent AdminSetUserPassword must leave the user CONFIRMED, got "
        f"{user.get('UserStatus')!r}"
    )

    # --- the echo target: a Lambda that reports back the x-amzn-oidc-* headers it received ---
    fn_arn = _echo_lambda(ctx, iam, lam, marker)
    tg_arn = elb.create_target_group(
        Name=ctx.unique_name("s2r-e2a-tg-")[:32].rstrip("-"), TargetType="lambda",
        Tags=[{"Key": "sim2real:managed", "Value": "true"}])["TargetGroups"][0]["TargetGroupArn"]
    ctx.on_cleanup(lambda: _delete_target_group(elb, tg_arn))
    lam.add_permission(
        FunctionName=fn_arn, StatementId="elbv2-invoke", Action="lambda:InvokeFunction",
        Principal="elasticloadbalancing.amazonaws.com", SourceArn=tg_arn)
    _retry_throttle(lambda: elb.register_targets(TargetGroupArn=tg_arn, Targets=[{"Id": fn_arn}]))

    def _auth(on_unauthenticated: str) -> dict:
        return {
            "Type": "authenticate-cognito", "Order": 1,
            "AuthenticateCognitoConfig": {
                "UserPoolArn": pool_arn, "UserPoolClientId": client_id,
                "UserPoolDomain": domain_prefix, "Scope": _SCOPE,
                "OnUnauthenticatedRequest": on_unauthenticated,
            },
        }

    forward = {"Type": "forward", "Order": 2, "TargetGroupArn": tg_arn}
    listener_arn = elb.create_listener(
        LoadBalancerArn=lb_arn, Protocol="HTTPS", Port=443,
        Certificates=[{"CertificateArn": cert_arn}],
        DefaultActions=[_auth("authenticate"), forward],
    )["Listeners"][0]["ListenerArn"]
    ctx.on_cleanup(lambda: elb.delete_listener(ListenerArn=listener_arn))
    allow_rule = elb.create_rule(
        ListenerArn=listener_arn, Priority=1,
        Conditions=[{"Field": "path-pattern", "PathPatternConfig": {"Values": ["/allow*"]}}],
        Actions=[_auth("allow"), forward],
        Tags=[{"Key": "sim2real:managed", "Value": "true"}],
    )["Rules"][0]["RuleArn"]
    ctx.on_cleanup(lambda: elb.delete_rule(RuleArn=allow_rule))

    state = _poll_until(
        lambda: elb.describe_load_balancers(
            LoadBalancerArns=[lb_arn])["LoadBalancers"][0]["State"]["Code"],
        lambda code: code in ("active", "failed"),
        timeout_s=600, interval_s=10,
        description="the load balancer reaches a terminal provisioning state",
    )
    assert state == "active", f"expected load balancer state 'active', got {state!r}"

    tmpdir = tempfile.mkdtemp(prefix="sim2real-xsvc-e2a-")
    ctx.on_cleanup(lambda: shutil.rmtree(tmpdir, ignore_errors=True))
    trust_path = os.path.join(tmpdir, "alb-trust.pem")
    with open(trust_path, "wb") as fh:
        fh.write(_pem(root))

    # --- positive control FIRST: allow forwards an anonymous request, carrying no claims ---
    anon = _poll_until(
        lambda: _alb_request(lb_addr, host, "/allow/anon", trust_path),
        lambda r: r["status"] != 503,
        timeout_s=300, interval_s=10,
        description="the lambda target answering through the allow rule (503 = not yet wired)",
    )
    assert anon["status"] == 200, (
        f"an anonymous request to an OnUnauthenticatedRequest=allow rule must reach the target "
        f"and be served 200, got {anon['status']} {anon['reason']!r} body={anon['body'][:200]!r}"
    )
    anon_echo = _echo(anon, marker)
    assert anon_echo["path"] == "/allow/anon", (
        f"the target must see the request path /allow/anon, got {anon_echo['path']!r}"
    )
    assert anon_echo["oidc"] == {}, (
        f"an unauthenticated request forwarded by an allow rule must carry NO x-amzn-oidc-* "
        f"headers, the target received {sorted(anon_echo['oidc'])!r}"
    )
    assert not any(c.split("=", 1)[0].startswith(_SESSION_COOKIE) for c in anon["cookies"]), (
        f"an anonymous allow-rule request must not be issued a session cookie, got "
        f"{anon['cookies']!r}"
    )

    # --- the protected path redirects to the hosted UI and sets the nonce cookie ---
    protected = f"/app/{uid}?probe=1"
    first = _alb_request(lb_addr, host, protected, trust_path)
    assert first["status"] == 302, (
        f"an unauthenticated request to the authenticate rule must be redirected, got "
        f"{first['status']} {first['reason']!r}"
    )
    authorize = urllib.parse.urlsplit(first["headers"].get("location", ""))
    assert (authorize.scheme, authorize.path) == ("https", "/oauth2/authorize") and (
        _hosted_ui_host(authorize.netloc, domain_prefix, ctx.region)
    ), (
        f"the redirect must target https://{domain_prefix}.auth.{ctx.region}.<domain>"
        f"/oauth2/authorize, got {first['headers'].get('location')!r}"
    )
    hosted_ui = authorize.netloc
    alb_state = _query(authorize.query).get("state")
    assert alb_state, f"the authorize redirect must carry a state value: {authorize.query!r}"
    nonce_cookies = _cookie_pairs(first["cookies"], "AWSALBAuthNonce")
    assert nonce_cookies, (
        f"the redirect must set the AWSALBAuthNonce cookie, got {first['cookies']!r}"
    )

    # --- sign in through the hosted UI ---
    jar: dict[str, str] = {}
    login = _hosted_ui_request(ctx, hosted_ui, "GET", f"{authorize.path}?{authorize.query}", jar)
    assert login["status"] == 302, (
        f"the hosted UI /oauth2/authorize must 302 to its login page, got {login['status']}"
    )
    login_url = urllib.parse.urlsplit(login["headers"].get("location", ""))
    assert login_url.path == "/login", (
        f"/oauth2/authorize must redirect to /login, got {login['headers'].get('location')!r}"
    )
    page = _hosted_ui_request(ctx, hosted_ui, "GET", f"/login?{login_url.query}", jar)
    assert page["status"] == 200, f"the hosted UI login page answered {page['status']}"
    assert jar.get("XSRF-TOKEN"), f"the login page must set XSRF-TOKEN, cookies: {sorted(jar)!r}"
    signed_in = _hosted_ui_request(
        ctx, hosted_ui, "POST", f"/login?{login_url.query}", jar,
        body=urllib.parse.urlencode({"_csrf": jar["XSRF-TOKEN"], "username": email,
                                     "password": password, "signInSubmitButton": "Sign in"}))
    assert signed_in["status"] == 302, (
        f"a correct hosted-UI sign-in must 302 to the callback, got {signed_in['status']}"
    )
    code_url = urllib.parse.urlsplit(signed_in["headers"].get("location", ""))
    code_query = _query(code_url.query)
    assert f"{code_url.scheme}://{code_url.netloc}{code_url.path}" == callback, (
        f"the hosted UI must redirect to the registered callback {callback}, got "
        f"{signed_in['headers'].get('location')!r}"
    )
    assert code_query.get("code") and code_query.get("state") == alb_state, (
        f"the callback must carry an authorization code and echo the ALB's state {alb_state!r}, "
        f"got {code_query!r}"
    )

    # --- the ALB redeems the code and mints the session cookie ---
    idp = _alb_request(lb_addr, host, f"{code_url.path}?{code_url.query}", trust_path,
                       cookie="; ".join(nonce_cookies))
    assert idp["status"] == 302, (
        f"/oauth2/idpresponse with a valid code must 302 back to the original URL, got "
        f"{idp['status']} {idp['reason']!r} body={idp['body'][:200]!r}"
    )
    assert idp["headers"].get("location") == f"https://{host}{protected}", (
        f"the post-login redirect must return to the originally requested URL "
        f"https://{host}{protected}, got {idp['headers'].get('location')!r}"
    )
    session = _cookie_pairs(idp["cookies"], _SESSION_COOKIE)
    names = [p.split("=", 1)[0] for p in session]
    assert f"{_SESSION_COOKIE}-0" in names, (
        f"the code exchange must set {_SESSION_COOKIE}-0, Set-Cookie names were "
        f"{[c.split('=', 1)[0] for c in idp['cookies']]!r}"
    )

    # --- replay the session: the target receives the identity and signed claims ---
    served = _alb_request(lb_addr, host, protected, trust_path, cookie="; ".join(session))
    assert served["status"] == 200, (
        f"replaying the session cookie must reach the target, got {served['status']} "
        f"{served['reason']!r} location={served['headers'].get('location')!r}"
    )
    echo = _echo(served, marker)
    oidc = echo["oidc"]
    assert oidc.get("x-amzn-oidc-identity") == sub, (
        f"x-amzn-oidc-identity must be the signed-in user's sub {sub!r}, got "
        f"{oidc.get('x-amzn-oidc-identity')!r}"
    )
    data_jwt = oidc.get("x-amzn-oidc-data")
    assert data_jwt and data_jwt.count(".") == 2, (
        f"x-amzn-oidc-data must be a three-part JWT, got {data_jwt!r}"
    )
    head_b64, body_b64, sig_b64 = data_jwt.split(".")
    header, claims = json.loads(_b64(head_b64)), json.loads(_b64(body_b64))
    assert header.get("alg") == "ES256", (
        f"the ALB signs x-amzn-oidc-data with ES256, header was {header!r}"
    )
    assert header.get("signer") == lb_arn, (
        f"the JWT header must name this load balancer as signer {lb_arn!r}, got "
        f"{header.get('signer')!r}"
    )
    assert header.get("client") == client_id, (
        f"the JWT header must carry the app client id {client_id!r}, got {header.get('client')!r}"
    )
    assert claims.get("sub") == sub and claims.get("email") == email, (
        f"the signed claims must be this user's (sub={sub!r}, email={email!r}), got "
        f"sub={claims.get('sub')!r} email={claims.get('email')!r}"
    )
    _verify_es256(f"{head_b64}.{body_b64}".encode(), _b64(sig_b64),
                  _elb_public_key(ctx, header.get("kid")))
    access = oidc.get("x-amzn-oidc-accesstoken")
    assert access and access.count(".") == 2, (
        f"x-amzn-oidc-accesstoken must be the user pool's access token JWT, got {access!r}"
    )
    access_claims = json.loads(_b64(access.split(".")[1]))
    assert (access_claims.get("client_id"), access_claims.get("sub"),
            access_claims.get("token_use")) == (client_id, sub, "access"), (
        f"the forwarded access token must be this client's access token for this user, got "
        f"client_id={access_claims.get('client_id')!r} sub={access_claims.get('sub')!r} "
        f"token_use={access_claims.get('token_use')!r}"
    )

    # --- a session cookie altered in one character is not a session ---
    tampered = _tamper(session)
    refused = _alb_request(lb_addr, host, protected, trust_path, cookie="; ".join(tampered))
    assert refused["status"] == 302, (
        f"a tampered {_SESSION_COOKIE}-0 must be sent back to the hosted UI with a 302, got "
        f"{refused['status']} {refused['reason']!r}"
    )
    again = urllib.parse.urlsplit(refused["headers"].get("location", ""))
    assert (again.scheme, again.netloc, again.path) == (
        "https", hosted_ui, "/oauth2/authorize"
    ), (
        f"the tampered-cookie redirect must target the hosted UI authorize endpoint, got "
        f"{refused['headers'].get('location')!r}"
    )
    assert marker.encode() not in refused["body"], (
        "a tampered session cookie reached the target: the echo marker is in the response body"
    )


# ===== helpers =====
_THROTTLE_CODES = ("ThrottlingException", "Throttling", "TooManyRequestsException",
                   "RequestInProgressException")

_ECHO_SRC = '''
import json
import os


def lambda_handler(event, context):
    headers = event.get("headers") or {}
    return {
        "statusCode": 200, "statusDescription": "200 OK", "isBase64Encoded": False,
        "headers": {"Content-Type": "application/json"},
        "body": json.dumps({
            "marker": os.environ["MARKER"],
            "path": event.get("path"),
            "oidc": {k.lower(): v for k, v in headers.items()
                     if k.lower().startswith("x-amzn-oidc")},
        }),
    }
'''


def _retry_throttle(fn, attempts=7, base_delay=4.0):
    """Retry fn() on throttle codes (test-infra robustness, not a behavioral assertion)."""
    last = None
    for i in range(attempts):
        try:
            return fn()
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") not in _THROTTLE_CODES:
                raise
            last = exc
            time.sleep(base_delay * (i + 1))
    raise last


def _poll_until(probe, predicate, *, timeout_s=120, interval_s=3.0, description="condition"):
    """Poll probe() until predicate(result) is truthy; return the final result. Raises on
    timeout — never returns the last value."""
    deadline = time.monotonic() + timeout_s
    last_result = None
    while time.monotonic() < deadline:
        last_result = probe()
        if predicate(last_result):
            return last_result
        time.sleep(interval_s)
    raise AssertionError(
        f"{description} not met within {timeout_s}s. Last result: {last_result!r}"
    )


def _query(raw: str) -> dict[str, str]:
    """Decode a URL query per RFC 3986 — percent-escapes only. NOT parse_qsl: the hosted UI
    echoes `state` with a literal '+' that form decoding would turn into a space."""
    out = {}
    for part in raw.split("&"):
        name, _eq, value = part.partition("=")
        out[urllib.parse.unquote(name)] = urllib.parse.unquote(value)
    return out


def _left(ctx) -> float:
    """The check's remaining budget; outside a runner (no budget) the hosted-UI DNS wait."""
    left = ctx.time_left()
    return _HOSTED_UI_DNS_TIMEOUT_S if left is None else left


def _b64(segment: str) -> bytes:
    """base64url-decode a JWT segment, tolerating the '=' padding the ALB emits."""
    segment = segment.rstrip("=")
    return base64.urlsafe_b64decode(segment + "=" * (-len(segment) % 4))


def _elb_public_key(ctx, kid: str | None) -> bytes:
    """The ALB's published signing key for `kid`, from the regional public-keys endpoint."""
    assert kid, "the x-amzn-oidc-data header must carry a kid naming its signing key"
    # The documented regional key endpoint, which a customer builds from the region: no response
    # publishes it, so no address helper takes it (endpoint_route maps only published addresses).
    # It is dialed as built, like the ALB's target code does; on an emulator the egress guard
    # refuses it and the check reports CapabilityNotOffered (SimParity CONTRACT, address helpers).
    base = f"https://public-keys.auth.elb.{ctx.region}.amazonaws.com"
    request = urllib.request.Request(f"{base}/{urllib.parse.quote(kid)}")  # customer-built AWS host
    with urllib.request.urlopen(request, timeout=30, context=_ssl_context(ctx.http_verify)) as resp:  # noqa: S310  # customer-built AWS host
        return resp.read()


def _ssl_context(verify):
    """An SSLContext honouring ``ctx.http_verify``: True, False, or a CA bundle path."""
    if verify is False:
        return ssl._create_unverified_context()
    return ssl.create_default_context(cafile=verify if isinstance(verify, str) else None)


def _verify_es256(signing_input: bytes, signature: bytes, public_pem: bytes) -> None:
    """Verify a JWS ES256 signature (raw r||s, RFC 7518 §3.4) against a PEM public key."""
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    assert len(signature) == 64, (
        f"an ES256 JWS signature is 64 raw bytes (r||s), got {len(signature)} bytes"
    )
    key = serialization.load_pem_public_key(public_pem)
    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    try:
        key.verify(encode_dss_signature(r, s), signing_input, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise AssertionError(
            "x-amzn-oidc-data does not verify against the region's published ELB public key"
        ) from None


def _tamper(session_pairs: list[str]) -> list[str]:
    """Alter ONE character in the middle of the -0 cookie's value; leave every other part."""
    out = []
    for pair in session_pairs:
        name, _eq, value = pair.partition("=")
        if name == f"{_SESSION_COOKIE}-0":
            i = len(value) // 2
            value = value[:i] + ("A" if value[i] != "A" else "B") + value[i + 1:]
        out.append(f"{name}={value}")
    return out


def _cookie_pairs(set_cookies: list[str], prefix: str) -> list[str]:
    """`name=value` for every Set-Cookie whose name starts with `prefix` and is not expired."""
    pairs = []
    for raw in set_cookies:
        pair = raw.split(";", 1)[0].strip()
        name, _eq, value = pair.partition("=")
        if name.startswith(prefix) and value:
            pairs.append(pair)
    return pairs


def _echo(response: dict, marker: str) -> dict:
    try:
        doc = json.loads(response["body"])
    except ValueError:
        raise AssertionError(
            f"the target's answer is not the echo JSON: {response['body'][:300]!r}"
        ) from None
    assert doc.get("marker") == marker, (
        f"the response did not come from this run's echo target: marker {doc.get('marker')!r}"
    )
    return doc


def _crypto():
    """Lazily import `cryptography`; a missing module raises ImportError, the runner's fault."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    return x509, hashes, serialization, rsa, NameOID


def _subject(cn):
    x509, _h, _s, _r, NameOID = _crypto()
    assert len(cn) <= 64, f"CN {cn!r} is {len(cn)} chars; X.509 caps it at 64"
    return x509.Name([
        x509.NameAttribute(NameOID.COMMON_NAME, cn),
        x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, "sim2real-xsvc-not-a-real-key"),
    ])


def _pem(cert):
    _x, _h, serialization, _r, _n = _crypto()
    return cert.public_bytes(serialization.Encoding.PEM)


def _key_pem(key):
    """PEM-serialise a key generated moments ago in this process. It is not a credential."""
    _x, _h, serialization, _r, _n = _crypto()
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )


def _rsa_key():
    _x, _h, _s, rsa, _n = _crypto()
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def _root_ca(cn):
    """A self-signed RSA-2048 CA, used here as the CLIENT'S ONLY TRUST ANCHOR."""
    x509, hashes, _s, _r, _n = _crypto()
    key = _rsa_key()
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_subject(cn)).issuer_name(_subject(cn))
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True, content_commitment=False, key_encipherment=False,
                data_encipherment=False, key_agreement=False, key_cert_sign=True,
                crl_sign=True, encipher_only=False, decipher_only=False),
            critical=True)
        .sign(key, hashes.SHA256())
    )
    return cert, key


def _leaf(cn, sans, issuer_cn, issuer_key):
    x509, hashes, _s, _r, _n = _crypto()
    key = _rsa_key()
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(_subject(cn)).issuer_name(_subject(issuer_cn))
        .public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(s) for s in sans]), critical=False)
        .sign(issuer_key, hashes.SHA256())
    )
    return cert, key


def _echo_lambda(ctx, iam, lam, marker: str) -> str:
    """A python3.12 function that echoes x-amzn-oidc-* headers. Its role grants NOTHING — not
    even CloudWatch Logs — so the function cannot create a log group that outlives the run."""
    role_name = ctx.unique_name("sim2real-xsvc-e2a-role-")[:64]
    role_arn = iam.create_role(
        RoleName=role_name,
        AssumeRolePolicyDocument=json.dumps({
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "sts:AssumeRole",
                           "Principal": {"Service": "lambda.amazonaws.com"}}],
        }),
        Tags=[{"Key": "sim2real:managed", "Value": "true"}],
    )["Role"]["Arn"]
    ctx.on_cleanup(lambda: iam.delete_role(RoleName=role_name))

    fn_name = ctx.unique_name("sim2real-xsvc-e2a-fn-")[:64]
    logs = ctx.client("logs")
    ctx.on_cleanup(lambda: _delete_log_group(logs, f"/aws/lambda/{fn_name}"))
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("lambda_function.py", _ECHO_SRC)

    def _try_create():
        # A freshly created role is not yet assumable by Lambda (IAM propagation exposes no
        # condition to poll), so the create itself is the probe.
        try:
            return lam.create_function(
                FunctionName=fn_name, Runtime="python3.12", Role=role_arn,
                Handler="lambda_function.lambda_handler", Code={"ZipFile": buf.getvalue()},
                Timeout=10, MemorySize=128, Environment={"Variables": {"MARKER": marker}},
                Tags={"sim2real:managed": "true"},
            )["FunctionArn"]
        except ClientError as exc:
            if exc.response.get("Error", {}).get("Code") == "InvalidParameterValueException":
                return None
            raise

    fn_arn = _poll_until(_try_create, lambda a: a is not None, timeout_s=180, interval_s=5,
                         description="lambda accepting the freshly created execution role")
    ctx.on_cleanup(lambda: lam.delete_function(FunctionName=fn_name))
    _poll_until(lambda: lam.get_function_configuration(FunctionName=fn_name).get("State"),
                lambda s: s == "Active", timeout_s=180, interval_s=3,
                description="the echo lambda reaching State=Active")
    return fn_arn


def _delete_log_group(logs, name: str) -> None:
    """Reap in a loop: a buffered flush can recreate the group after the function is gone."""
    for _ in range(3):
        try:
            logs.delete_log_group(logGroupName=name)
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceNotFoundException":
                raise RuntimeError(f"log group {name} not deleted: {exc!r}") from exc
        time.sleep(5)
    if logs.describe_log_groups(logGroupNamePrefix=name).get("logGroups"):
        raise RuntimeError(f"log group {name} reappeared after deletion")


def _delete_user_pool(cog, pool_id: str) -> None:
    """DeleteUserPool can refuse right after DeleteUserPoolDomain; bounded retry, then report."""
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            cog.delete_user_pool(UserPoolId=pool_id)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] == "ResourceNotFoundException":
                return
            print(f"[LEAK-RETRY] user pool {pool_id} not yet deletable: {exc!r}")
            time.sleep(5)
    raise RuntimeError(f"user pool {pool_id} not deleted after retries")


def _delete_certificate(acm, cert_arn: str) -> None:
    """ACM refuses to delete a certificate a listener still references, and the reference clears
    asynchronously after the listener goes. Bounded retry, then report rather than raise."""
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            acm.delete_certificate(CertificateArn=cert_arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceInUseException":
                raise RuntimeError(
                    f"acm certificate {cert_arn} not deleted: {exc!r}"
                ) from exc
            time.sleep(5)
    raise RuntimeError(f"acm certificate still in use, not deleted: {cert_arn}")


def _delete_target_group(elb, tg_arn: str) -> None:
    deadline = time.monotonic() + 120
    while time.monotonic() < deadline:
        try:
            elb.delete_target_group(TargetGroupArn=tg_arn)
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] != "ResourceInUse":
                raise RuntimeError(f"target group {tg_arn} not deleted: {exc!r}") from exc
            time.sleep(5)
    raise RuntimeError(f"target group still in use, not deleted: {tg_arn}")


def _delete_load_balancer(elb, lb_arn: str) -> None:
    """Delete the ALB and wait for it to disappear, so the security group and subnets that
    follow in the teardown are not blocked by its ENIs."""
    try:
        elb.delete_load_balancer(LoadBalancerArn=lb_arn)
    except ClientError as exc:
        teardown_code = exc.response.get("Error", {}).get("Code", "")
        if teardown_code not in ("LoadBalancerNotFound",):
            raise RuntimeError(f"load balancer {lb_arn} not deleted: {exc!r}") from exc
        return
    deadline = time.monotonic() + 180
    while time.monotonic() < deadline:
        try:
            elb.describe_load_balancers(LoadBalancerArns=[lb_arn])
        except ClientError:
            return
        time.sleep(5)
    raise RuntimeError(f"load balancer {lb_arn} still present after delete")


def _retry_dependency(fn, description: str, timeout_s: float = 300.0) -> None:
    """A teardown step that must wait out the ALB's lingering ENIs. Never raises: on_cleanup
    swallows exceptions, so a failure has to be printed to be visible."""
    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        try:
            fn()
            return
        except ClientError as exc:
            if exc.response["Error"]["Code"] not in ("DependencyViolation",
                                                     "InvalidGroup.InUse"):
                raise RuntimeError(f"{description} failed: {exc!r}") from exc
            last = exc
            time.sleep(10)
    raise RuntimeError(f"{description} never succeeded within {timeout_s}s: {last!r}")


def _public_vpc(ctx, ec2) -> tuple[str, list[str], str]:
    """A VPC with a public subnet in each of two AZs and a security group open on 443, built
    rather than adopted: a freshly provisioned account may have no default VPC."""
    def tags_for(kind: str) -> list[dict]:
        return [{
            "ResourceType": kind,
            "Tags": [{"Key": "sim2real:managed", "Value": "true"},
                     {"Key": "sim2real", "Value": _TAG_VALUE}],
        }]

    vpc_id = ec2.create_vpc(
        CidrBlock="10.61.0.0/16", TagSpecifications=tags_for("vpc"))["Vpc"]["VpcId"]
    ctx.on_cleanup(
        lambda: _retry_dependency(lambda: ec2.delete_vpc(VpcId=vpc_id), f"delete vpc {vpc_id}")
    )
    _poll_until(lambda: ec2.describe_vpcs(VpcIds=[vpc_id])["Vpcs"][0],
                lambda v: v.get("State") == "available",
                timeout_s=120, interval_s=3, description=f"vpc {vpc_id} available")

    igw_id = ec2.create_internet_gateway(
        TagSpecifications=tags_for("internet-gateway"))["InternetGateway"]["InternetGatewayId"]
    ctx.on_cleanup(
        lambda: _retry_dependency(
            lambda: ec2.delete_internet_gateway(InternetGatewayId=igw_id),
            f"delete internet gateway {igw_id}",
        )
    )
    ec2.attach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id)
    ctx.on_cleanup(
        lambda: _retry_dependency(
            lambda: ec2.detach_internet_gateway(InternetGatewayId=igw_id, VpcId=vpc_id),
            f"detach internet gateway {igw_id}",
        )
    )

    zones = sorted(
        z["ZoneName"] for z in ec2.describe_availability_zones(
            Filters=[{"Name": "state", "Values": ["available"]},
                     {"Name": "zone-type", "Values": ["availability-zone"]}]
        )["AvailabilityZones"]
    )
    assert len(zones) >= 2, (
        f"an application load balancer needs subnets in two availability zones; {ctx.region} "
        f"reports {zones!r}"
    )
    subnet_ids = []
    for index, zone in enumerate(zones[:2]):
        subnet_id = ec2.create_subnet(
            VpcId=vpc_id, CidrBlock=f"10.61.{index + 1}.0/24", AvailabilityZone=zone,
            TagSpecifications=tags_for("subnet"))["Subnet"]["SubnetId"]
        ctx.on_cleanup(
            lambda _s=subnet_id: _retry_dependency(
                lambda: ec2.delete_subnet(SubnetId=_s), f"delete subnet {_s}"
            )
        )
        subnet_ids.append(subnet_id)

    route_table_id = ec2.create_route_table(
        VpcId=vpc_id, TagSpecifications=tags_for("route-table"))["RouteTable"]["RouteTableId"]
    ctx.on_cleanup(
        lambda: _retry_dependency(
            lambda: ec2.delete_route_table(RouteTableId=route_table_id),
            f"delete route table {route_table_id}",
        )
    )
    ec2.create_route(RouteTableId=route_table_id, DestinationCidrBlock="0.0.0.0/0",
                     GatewayId=igw_id)
    for subnet_id in subnet_ids:
        association = ec2.associate_route_table(
            RouteTableId=route_table_id, SubnetId=subnet_id)["AssociationId"]
        ctx.on_cleanup(
            lambda _a=association: _retry_dependency(
                lambda: ec2.disassociate_route_table(AssociationId=_a),
                f"disassociate route table association {_a}",
            )
        )

    sg_id = ec2.create_security_group(
        GroupName=ctx.unique_name("sim2real-xsvc-e2a-sg-"),
        Description="sim2real-xsvc alb cognito login probe", VpcId=vpc_id,
        TagSpecifications=tags_for("security-group"))["GroupId"]
    ctx.on_cleanup(
        lambda: _retry_dependency(
            lambda: ec2.delete_security_group(GroupId=sg_id), f"delete security group {sg_id}"
        )
    )
    ec2.authorize_security_group_ingress(
        GroupId=sg_id,
        IpPermissions=[{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443,
                        "IpRanges": [{"CidrIp": c,
                                      "Description": "sim2real-xsvc https probe"} for c in ctx.ingress_cidrs()]}])
    return vpc_id, subnet_ids, sg_id


def _alb_request(address: tuple[str, int], sni_host: str, path: str, trust_path: str, *,
                 cookie: str | None = None, timeout_s: float = 600.0) -> dict:
    """One HTTPS GET to the ALB over a raw TLS socket, verifying the chain against `trust_path`
    only and presenting `sni_host` as SNI and Host. Never follows redirects — the redirect IS the
    subject. Connection failures retry because an ALB's DNS record can lag its `active` state;
    expiry is a FAIL ("provisioned but unconnectable"), never a skip."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.load_verify_locations(cafile=trust_path)
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED
    lines = [f"GET {path} HTTP/1.1", f"Host: {sni_host}", "Connection: close",
             "User-Agent: sim2real-xsvc"]
    if cookie:
        lines.append(f"Cookie: {cookie}")
    request = ("\r\n".join(lines) + "\r\n\r\n").encode()

    deadline = time.monotonic() + timeout_s
    last = None
    while time.monotonic() < deadline:
        try:
            with socket.create_connection(address, timeout=15) as raw:
                with context.wrap_socket(raw, server_hostname=sni_host) as tls:
                    tls.sendall(request)
                    payload = b""
                    while True:
                        chunk = tls.recv(8192)
                        if not chunk:
                            break
                        payload += chunk
            return _parse_http(payload)
        except (OSError, ssl.SSLError) as exc:
            last = f"{type(exc).__name__}: {exc}"
            time.sleep(5)
    raise AssertionError(
        f"the load balancer at {address!r} was active but never answered an HTTPS request for "
        f"{path!r} within {timeout_s}s -- provisioned but unconnectable. Last error: {last}"
    )


def _parse_http(payload: bytes) -> dict:
    """Split a raw HTTP/1.1 response into status, reason, headers (last wins), cookies and an
    un-chunked body."""
    head, _sep, body = payload.partition(b"\r\n\r\n")
    lines = head.decode(errors="replace").split("\r\n")
    assert lines and lines[0].startswith("HTTP/"), (
        f"the load balancer did not answer with an HTTP status line: {payload[:120]!r}"
    )
    parts = lines[0].split(" ", 2)
    assert len(parts) >= 2 and parts[1].isdigit(), f"unparseable HTTP status line {lines[0]!r}"
    headers: dict[str, str] = {}
    cookies: list[str] = []
    for line in lines[1:]:
        name, _colon, value = line.partition(":")
        key = name.strip().lower()
        if key == "set-cookie":
            cookies.append(value.strip())
        elif key:
            headers[key] = value.strip()
    if headers.get("transfer-encoding", "").lower() == "chunked":
        body = _dechunk(body)
    return {"status": int(parts[1]), "reason": parts[2] if len(parts) > 2 else "",
            "headers": headers, "cookies": cookies, "body": body}


def _dechunk(body: bytes) -> bytes:
    out, rest = b"", body
    while rest:
        size_line, _crlf, rest = rest.partition(b"\r\n")
        size = int(size_line.split(b";", 1)[0] or b"0", 16)
        if size == 0:
            break
        out, rest = out + rest[:size], rest[size + 2:]
    return out


def _hosted_ui_host(netloc: str, domain_prefix: str, region: str) -> bool:
    """A Cognito hosted-UI host: the domain prefix created here, the `auth` service label and the
    region, under whatever domain the target serves it from."""
    labels = netloc.split(".")
    return labels[:3] == [domain_prefix, "auth", region] and len(labels) > 3 and all(labels[3:])


def _hosted_ui_request(ctx, hostname: str, method: str, path: str, jar: dict, *,
                       body: str | None = None) -> dict:
    """One request to the Cognito hosted UI (public CA), carrying and updating `jar`. Name
    resolution failures retry past the resolver's 900 s negative-cache TTL (see
    _HOSTED_UI_DNS_TIMEOUT_S); any other failure is raised as itself."""
    headers = {"User-Agent": "sim2real-xsvc"}
    if jar:
        headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in jar.items())
    if body is not None:
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    # The published hosted-UI host, dialed by name so its TLS server name is that host.
    url = urllib.parse.urlsplit(ctx.endpoint_url(hostname))
    deadline = time.monotonic() + min(_HOSTED_UI_DNS_TIMEOUT_S, _left(ctx))
    while True:
        if url.scheme == "https":
            conn = http.client.HTTPSConnection(url.hostname, url.port, timeout=30,
                                               context=_ssl_context(ctx.http_verify))
        else:
            conn = http.client.HTTPConnection(url.hostname, url.port, timeout=30)
        try:
            conn.request(method, path, body=body, headers=headers)
            resp = conn.getresponse()
            data = resp.read()
            break
        except socket.gaierror as exc:
            if time.monotonic() > deadline:
                raise AssertionError(
                    f"the hosted UI {hostname!r} never resolved within "
                    f"{_HOSTED_UI_DNS_TIMEOUT_S}s: {exc}"
                ) from None
            time.sleep(2)
        finally:
            conn.close()
    for name, value in resp.getheaders():
        if name.lower() == "set-cookie":
            cname, _eq, rest = value.partition("=")
            jar[cname.strip()] = rest.split(";", 1)[0]
    return {"status": resp.status, "headers": {k.lower(): v for k, v in resp.getheaders()},
            "body": data}


if __name__ == "__main__":
    from fidelity_tests_runner import main

    main(run)
