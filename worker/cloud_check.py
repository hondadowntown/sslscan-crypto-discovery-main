"""AWS encryption settings, read with a read-only access key that stays on the scanner.

Only Describe / List / Get calls are made. No data, object, secret or private key is read.
The AWS managed policy "SecurityAudit" is enough.
"""
from __future__ import annotations

from datetime import datetime, timezone

MAX_ITEMS = 3000
_OLD_PROTOCOLS = ("TLSv1", "TLSv1.1", "SSLv3")
_OLD_CLOUDFRONT = ("SSLv3", "TLSv1", "TLSv1_2016", "TLSv1.1_2016")
_ACM_KEY_TYPES = ["RSA_1024", "RSA_2048", "RSA_3072", "RSA_4096", "EC_prime256v1", "EC_secp384r1", "EC_secp521r1"]
_DENIED = ("AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "AuthorizationError")


class CloudScanError(ValueError):
    pass


def _session(cred: dict):
    try:
        import boto3
    except ImportError:
        raise CloudScanError("The AWS library is not installed on this scanner. Update the scanner.")
    return boto3.session.Session(aws_access_key_id=cred.get("access_key_id"),
                                 aws_secret_access_key=cred.get("secret_access_key"),
                                 aws_session_token=cred.get("session_token") or None)


def _error_code(exc: Exception) -> str:
    return str((getattr(exc, "response", None) or {}).get("Error", {}).get("Code") or type(exc).__name__)


def _pages(client, operation: str, key: str, **params):
    if client.can_paginate(operation):
        for page in client.get_paginator(operation).paginate(**params):
            yield from page.get(key) or []
    else:
        yield from getattr(client, operation)(**params).get(key) or []


def _item(service, region, resource, check, status, summary, severity="Info", quantum=""):
    return {"service": service, "region": region, "resource": str(resource)[:255], "check": check, "status": status,
            "severity": severity if status == "risk" else "Info", "quantum": quantum, "summary": summary}


def check_load_balancers(client, region):
    policies: dict[str, list[str]] = {}
    for lb in _pages(client, "describe_load_balancers", "LoadBalancers"):
        name = lb.get("LoadBalancerName")
        where = "internet-facing" if lb.get("Scheme") == "internet-facing" else "internal"
        for listener in _pages(client, "describe_listeners", "Listeners", LoadBalancerArn=lb["LoadBalancerArn"]):
            resource = f"{name}:{listener.get('Port')}"
            protocol = listener.get("Protocol")
            if protocol in ("HTTPS", "TLS"):
                policy = listener.get("SslPolicy") or ""
                if policy not in policies:
                    found = client.describe_ssl_policies(Names=[policy]).get("SslPolicies") or [{}]
                    policies[policy] = found[0].get("SslProtocols") or []
                allowed = policies[policy]
                old = [p for p in allowed if p in _OLD_PROTOCOLS]
                pq = "-PQ-" in policy
                text = (f"Policy {policy} ({', '.join(allowed) or 'protocols not reported'}), {where}. "
                        + ("Offers post-quantum key exchange." if pq else "No post-quantum key exchange."))
                yield _item("Load balancer", region, resource, "TLS policy", "risk" if old else "ok",
                            (f"Old TLS is allowed: {', '.join(old)}. " if old else "") + text, "High",
                            "safe" if pq else "vulnerable")
            elif protocol == "HTTP":
                actions = listener.get("DefaultActions") or []
                redirect = bool(actions) and all(a.get("Type") == "redirect" and (a.get("RedirectConfig") or {}).get("Protocol") == "HTTPS"
                                                 for a in actions)
                yield _item("Load balancer", region, resource, "Plain HTTP", "ok" if redirect else "risk",
                            f"HTTP listener, {where}: " + ("redirects to HTTPS." if redirect else "traffic is not encrypted."), "Medium")


def check_certificates(client, region, now=None):
    now = now or datetime.now(timezone.utc)
    for cert in _pages(client, "list_certificates", "CertificateSummaryList", Includes={"keyTypes": _ACM_KEY_TYPES}):
        algorithm = str(cert.get("KeyAlgorithm") or "unknown").replace("-", "_")
        expires = cert.get("NotAfter")
        problems = []
        if algorithm == "RSA_1024":
            problems.append("RSA 1024 is too short")
        if expires and expires < now:
            problems.append("the certificate has expired")
        text = f"Key {algorithm.replace('_', ' ', 1)}" + (f", expires {expires:%Y-%m-%d}" if expires else "") + \
               (", in use" if cert.get("InUse") else ", not in use") + ". Not post-quantum."
        yield _item("Certificate (ACM)", region, cert.get("DomainName") or cert.get("CertificateArn"), "Certificate",
                    "risk" if problems else "ok", (f"Problem: {'; '.join(problems)}. " if problems else "") + text,
                    "High", "vulnerable")


def check_keys(client, region):
    for entry in _pages(client, "list_keys", "Keys"):
        try:
            key = client.describe_key(KeyId=entry["KeyId"])["KeyMetadata"]
        except Exception as exc:  # one key's policy may refuse this login
            yield _item("Key (KMS)", region, entry["KeyId"], "Key", "unknown", f"Could not be read: {_error_code(exc)}.")
            continue
        if key.get("KeyManager") != "CUSTOMER" or key.get("KeyState") != "Enabled":
            continue
        spec = key.get("KeySpec") or key.get("CustomerMasterKeySpec") or "unknown"
        resource = key.get("Description") or key["KeyId"]
        if spec == "SYMMETRIC_DEFAULT":
            if key.get("Origin") not in (None, "AWS_KMS"):
                yield _item("Key (KMS)", region, resource, "Key", "ok", "AES-256 key with imported or external key material.", quantum="safe")
                continue
            try:
                on = client.get_key_rotation_status(KeyId=entry["KeyId"]).get("KeyRotationEnabled")
            except Exception as exc:
                yield _item("Key (KMS)", region, resource, "Key rotation", "unknown", f"Could not be read: {_error_code(exc)}.")
                continue
            yield _item("Key (KMS)", region, resource, "Key rotation", "ok" if on else "risk",
                        "AES-256 key, " + ("rotated automatically." if on else "automatic rotation is off."), "Low", "safe")
        elif spec.startswith(("RSA_", "ECC_", "SM2")):
            yield _item("Key (KMS)", region, resource, "Key type", "ok",
                        f"{spec.replace('_', ' ')}: fine today, broken by a large quantum computer.", quantum="vulnerable")
        else:
            yield _item("Key (KMS)", region, resource, "Key type", "ok", f"{spec.replace('_', ' ')}.",
                        quantum="safe" if spec.startswith(("ML_DSA", "ML_KEM", "HMAC")) else "")


def check_databases(client, region):
    for db in _pages(client, "describe_db_instances", "DBInstances"):
        on = bool(db.get("StorageEncrypted"))
        yield _item("Database (RDS)", region, db.get("DBInstanceIdentifier"), "Storage encryption", "ok" if on else "risk",
                    f"{db.get('Engine')}: storage is " + ("encrypted." if on else "not encrypted."), "High")


def check_volumes(client, region):
    for volume in _pages(client, "describe_volumes", "Volumes"):
        on = bool(volume.get("Encrypted"))
        used = ", ".join(a.get("InstanceId", "") for a in volume.get("Attachments") or []) or "not attached"
        yield _item("Disk (EBS)", region, volume.get("VolumeId"), "Disk encryption", "ok" if on else "risk",
                    ("Encrypted" if on else "Not encrypted") + f" ({used}).", "Medium")


def check_cloudfront(client, region="global"):
    for page in client.get_paginator("list_distributions").paginate():
        for dist in (page.get("DistributionList") or {}).get("Items") or []:
            name = (dist.get("Aliases") or {}).get("Items") or [dist.get("DomainName")]
            cert = dist.get("ViewerCertificate") or {}
            default = bool(cert.get("CloudFrontDefaultCertificate"))
            minimum = "TLSv1" if default else str(cert.get("MinimumProtocolVersion") or "unknown")
            old = minimum in _OLD_CLOUDFRONT
            yield _item("CDN (CloudFront)", region, name[0], "TLS policy", "risk" if old else "ok",
                        f"Minimum TLS policy {minimum}" + (" (fixed with the default cloudfront.net certificate)" if default else "")
                        + (": old TLS is allowed." if old else "."), "Medium" if default else "High", "vulnerable")
            behaviors = [dist.get("DefaultCacheBehavior") or {}] + ((dist.get("CacheBehaviors") or {}).get("Items") or [])
            if any(b.get("ViewerProtocolPolicy") == "allow-all" for b in behaviors):
                yield _item("CDN (CloudFront)", region, name[0], "Plain HTTP", "risk", "Visitors may use plain HTTP (allow-all).", "Medium")


# label -> (boto3 service, check)
REGIONAL_CHECKS = (
    ("Load balancers", "elbv2", check_load_balancers),
    ("Certificates", "acm", check_certificates),
    ("Keys", "kms", check_keys),
    ("Databases", "rds", check_databases),
    ("Disks", "ec2", check_volumes),
)


def scan_aws(cred: dict, regions: list[str] | None = None, *, should_stop=None, session=None) -> dict:
    session = session or _session(cred)
    from botocore.config import Config

    config = Config(connect_timeout=10, read_timeout=30, retries={"max_attempts": 4, "mode": "standard"})
    wanted = [r for r in (regions or cred.get("regions") or []) if r]
    home = wanted[0] if wanted else "us-east-1"
    try:
        account = session.client("sts", region_name=home, config=config).get_caller_identity().get("Account")
    except Exception as exc:
        raise CloudScanError(f"AWS did not accept the login ({_error_code(exc)}).")
    if not wanted:
        try:
            wanted = [r["RegionName"] for r in session.client("ec2", region_name=home, config=config).describe_regions()["Regions"]]
        except Exception as exc:
            raise CloudScanError(f"The regions could not be listed ({_error_code(exc)}). Enter the regions to scan.")

    items: list[dict] = []
    truncated = False

    def collect(label, region, produce):
        nonlocal truncated
        if should_stop:
            should_stop()
        try:
            for item in produce():
                if len(items) >= MAX_ITEMS:
                    truncated = True
                    return
                items.append(item)
        except Exception as exc:  # one service that may not be read must not lose the others
            code = _error_code(exc)
            reason = "this login is not allowed to read it" if code in _DENIED else code
            items.append(_item(label, region, "(all)", "Not checked", "unknown", f"Not checked: {reason}."))

    for region in wanted:
        for label, service, check in REGIONAL_CHECKS:
            collect(label, region, lambda: check(session.client(service, region_name=region, config=config), region))
    collect("CDN (CloudFront)", "global", lambda: check_cloudfront(session.client("cloudfront", region_name="us-east-1", config=config)))

    order = {"risk": 0, "unknown": 1, "ok": 2}
    severity = {"High": 0, "Medium": 1, "Low": 2, "Info": 3}
    items.sort(key=lambda i: (order[i["status"]], severity[i["severity"]], i["service"], i["region"], i["resource"]))
    return {"provider": "aws", "account_id": account, "regions": wanted, "items": items, "truncated": truncated,
            "counts": {s: sum(1 for i in items if i["status"] == s) for s in order}}
