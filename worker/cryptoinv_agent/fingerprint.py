"""Enterprise Infrastructure Asset Profiling & Service Fingerprinting.

Strictly separates infrastructure categories (server, firewall, HSM, KMS, Kubernetes, etc.)
from protocol/service types (tls_endpoint, ssh_server, database_tls, etc.).
Never classifies infrastructure category solely from open ports or certificate CNs;
preserves `unknown` and `inferred` classifications with structured evidence.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

from .config import DEFAULT_PORT_PROTOCOL_MAP
from .models import InfrastructureCategory, InfrastructureProfile, ToolCheckResult

# Curated enterprise MAC OUI prefixes (normalized uppercase XX:XX:XX)
MAC_OUI_VENDORS: dict[str, tuple[str, InfrastructureCategory | None, str]] = {
    "00:50:56": ("VMware", InfrastructureCategory.VIRTUAL_SERVER, "vmware_vm"),
    "00:0C:29": ("VMware", InfrastructureCategory.VIRTUAL_SERVER, "vmware_vm"),
    "00:15:5D": ("Microsoft", InfrastructureCategory.VIRTUAL_SERVER, "hyperv_vm"),
    "52:54:00": ("QEMU/KVM", InfrastructureCategory.VIRTUAL_SERVER, "kvm_vm"),
    "00:1B:21": ("Intel", InfrastructureCategory.PHYSICAL_SERVER, "nic_intel"),
    "D4:BE:D9": ("Dell", InfrastructureCategory.PHYSICAL_SERVER, "dell_server"),
    "3C:D9:2B": ("HPE", InfrastructureCategory.PHYSICAL_SERVER, "hpe_server"),
    "00:09:0F": ("Fortinet", InfrastructureCategory.FIREWALL, "fortigate"),
    "00:1B:17": ("Palo Alto Networks", InfrastructureCategory.FIREWALL, "pan_firewall"),
    "00:1E:13": ("Cisco", InfrastructureCategory.ROUTER, "cisco_ios"),
    "00:1C:73": ("Arista Networks", InfrastructureCategory.SWITCH, "arista_eos"),
    "24:A4:3C": ("Ubiquiti", InfrastructureCategory.WIRELESS_AP, "unifi_ap"),
    "00:01:D7": ("F5 Networks", InfrastructureCategory.LOAD_BALANCER, "bigip"),
    "AC:CC:8E": ("Axis Communications", InfrastructureCategory.CCTV, "ip_camera"),
    "44:19:B6": ("Hikvision", InfrastructureCategory.CCTV, "ip_camera"),
    "00:A0:98": ("NetApp", InfrastructureCategory.STORAGE, "ontap_storage"),
    "00:11:32": ("Synology", InfrastructureCategory.STORAGE, "nas_storage"),
}

# Multi-signal product/banner/OS signatures (never port-only or cert-CN-only!)
_PRODUCT_SIGNATURES: tuple[tuple[re.Pattern[str], dict[str, Any]], ...] = (
    (re.compile(r"fortigate|fortios|fortinet", re.I), {"manufacturer": "Fortinet", "product": "FortiGate", "category": InfrastructureCategory.FIREWALL, "subtype": "ngfw"}),
    (re.compile(r"pan-os|palo\s*alto", re.I), {"manufacturer": "Palo Alto Networks", "product": "PAN-OS", "category": InfrastructureCategory.FIREWALL, "subtype": "ngfw"}),
    (re.compile(r"big-?ip|f5\s*networks", re.I), {"manufacturer": "F5 Networks", "product": "BIG-IP", "category": InfrastructureCategory.LOAD_BALANCER, "subtype": "adc"}),
    (re.compile(r"netscaler|citrix\s*adc", re.I), {"manufacturer": "Citrix", "product": "NetScaler ADC", "category": InfrastructureCategory.LOAD_BALANCER, "subtype": "adc"}),
    (re.compile(r"imperva|modsecurity|aws\s*waf|cloudflare\s*waf|akamai\s*kona", re.I), {"product": "WAF", "category": InfrastructureCategory.WAF, "subtype": "web_application_firewall"}),
    (re.compile(r"cisco\s*(ios|nx-os|asa|xe)", re.I), {"manufacturer": "Cisco", "product": "Cisco IOS/NX-OS", "category": InfrastructureCategory.ROUTER, "subtype": "network_router"}),
    (re.compile(r"arista\s*eos|junos|juniper", re.I), {"category": InfrastructureCategory.SWITCH, "subtype": "managed_switch"}),
    (re.compile(r"unifi|aruba\s*ap|ruckus|meraki\s*mr", re.I), {"category": InfrastructureCategory.WIRELESS_AP, "subtype": "enterprise_ap"}),
    (re.compile(r"esxi|vmware\s*vsphere|proxmox|citrix\s*xenserver|hyper-v\s*host", re.I), {"category": InfrastructureCategory.HYPERVISOR, "subtype": "virtualization_host"}),
    (re.compile(r"kubernetes|kube-apiserver|k3s|openshift|eks|aks|gke", re.I), {"product": "Kubernetes", "category": InfrastructureCategory.KUBERNETES, "subtype": "k8s_control_plane"}),
    (re.compile(r"dockerd|containerd|podman", re.I), {"product": "Container Runtime", "category": InfrastructureCategory.CONTAINER, "subtype": "container_host"}),
    (re.compile(r"thales|luna\s*hsm|safenet|utimaco|entrust\s*nshield|cloudhsm", re.I), {"category": InfrastructureCategory.HSM, "subtype": "hardware_security_module"}),
    (re.compile(r"hashicorp\s*vault|aws\s*kms|azure\s*key\s*vault|google\s*cloud\s*kms|ciphertrust", re.I), {"category": InfrastructureCategory.KMS, "subtype": "key_management_service"}),
    (re.compile(r"ejbca|active\s*directory\s*certificate\s*services|adcs|dogtag|step-ca|digicert\s*ca", re.I), {"category": InfrastructureCategory.PKI, "subtype": "certificate_authority"}),
    (re.compile(r"veeam|commvault|veritas\s*netbackup|rubrik|cohesity", re.I), {"category": InfrastructureCategory.BACKUP, "subtype": "backup_appliance"}),
    (re.compile(r"netapp|ontap|synology|qnap|pure\s*storage|emc\s*isilon|truenas", re.I), {"category": InfrastructureCategory.STORAGE, "subtype": "enterprise_storage"}),
    (re.compile(r"hikvision|dahua|axis\s*camera|onvif|rtsp.*camera", re.I), {"category": InfrastructureCategory.CCTV, "subtype": "ip_camera"}),
    (re.compile(r"modbus|dnp3|s7comm|siemens\s*simatic|rockwell|scada|plc\b", re.I), {"category": InfrastructureCategory.OT, "subtype": "industrial_control"}),
    (re.compile(r"esp32|tuya|zigbee|mqtt\s*sensor|raspberry\s*pi|iot", re.I), {"category": InfrastructureCategory.IOT, "subtype": "iot_device"}),
    (re.compile(r"postgresql|mysql|mariadb|oracle\s*database|microsoft\s*sql\s*server|mongodb|redis", re.I), {"category": InfrastructureCategory.DATABASE_SERVER, "subtype": "rdbms_or_nosql"}),
    (re.compile(r"nginx|apache\s*httpd|microsoft-iis|caddy|litespeed", re.I), {"category": InfrastructureCategory.WEB_SERVER, "subtype": "http_server"}),
    (re.compile(r"tomcat|jboss|wildfly|weblogic|websphere|gunicorn|uvicorn|node\.js|jetty", re.I), {"category": InfrastructureCategory.APPLICATION_SERVER, "subtype": "app_runtime"}),
    (re.compile(r"windows\s*(10|11)|macos|mac\s*os\s*x", re.I), {"category": InfrastructureCategory.ENDPOINT, "subtype": "workstation"}),
)


def _lookup_mac_oui(mac: str | None) -> tuple[str | None, InfrastructureCategory | None, str]:
    if not mac:
        return None, None, ""
    norm = mac.strip().upper().replace("-", ":")
    parts = norm.split(":")
    if len(parts) < 3:
        return None, None, ""
    oui = ":".join(parts[:3])
    hit = MAC_OUI_VENDORS.get(oui)
    return hit if hit else (None, None, "")


def build_infrastructure_profile(
    *,
    input_target: str,
    resolved_ips: list[str] | None = None,
    resolved_name: str = "",
    open_ports: list[int] | None = None,
    checks: list[ToolCheckResult] | None = None,
    deployment_model: str = "on_premises",
    cloud_provider: str = "",
    port_protocol_map: dict[int, str] | None = None,
    mac_address: str | None = None,
    explicit_metadata: dict[str, Any] | None = None,
) -> InfrastructureProfile:
    """Build a multi-signal InfrastructureProfile strictly separated from service_types.

    Guarantees:
    - Never classifies `infrastructure_category` solely from open ports or certificate CNs.
    - Preserves `unknown` when only port/CN signals exist without corroborating OS/product/MAC/cloud evidence.
    - Distinguishes `observed` vs `inferred` vs `unknown` with structured evidence items.
    """
    ips = resolved_ips or []
    pmap = port_protocol_map or DEFAULT_PORT_PROTOCOL_MAP
    meta = explicit_metadata or {}

    ip_val = ""
    fqdn_val = ""
    hostname_val = ""
    try:
        ipaddress.ip_address(input_target)
        ip_val = input_target
        if resolved_name and resolved_name != input_target:
            fqdn_val = resolved_name
            hostname_val = resolved_name.split(".")[0]
    except ValueError:
        fqdn_val = input_target
        hostname_val = input_target.split(".")[0]
        ip_val = ips[0] if ips else ""

    # Separate service_types from infrastructure_category
    service_types = sorted({pmap.get(p, "unknown_service") for p in (open_ports or [])})

    evidence: list[dict[str, Any]] = []
    manufacturer: str | None = meta.get("manufacturer")
    product: str | None = meta.get("product")
    model: str | None = meta.get("model")
    os_name: str | None = meta.get("os_name")
    os_version: str | None = meta.get("os_version")
    firmware_version: str | None = meta.get("firmware_version")
    mac_val: str | None = mac_address or meta.get("mac_address")

    category = InfrastructureCategory.UNKNOWN
    subtype = "unknown"
    basis = "unknown"
    confidence = 0.0

    # Collect non-CN, non-port-only signals from tool checks (nmap OS/CPE/services, ssh-audit banners, HTTP headers)
    banner_signals: list[tuple[str, str]] = []
    for chk in checks or []:
        p = chk.parsed or {}
        if chk.tool == "nmap":
            if p.get("mac_address") and not mac_val:
                mac_val = str(p["mac_address"])
            if p.get("mac_vendor") and not manufacturer:
                manufacturer = str(p["mac_vendor"])
                evidence.append({"source": "nmap", "signal": "mac_vendor", "value": manufacturer})
            if p.get("os_name"):
                os_name = str(p["os_name"])
                os_version = str(p.get("os_version") or "") or os_version
                evidence.append({"source": "nmap", "signal": "os_fingerprint", "value": f"{os_name} {os_version or ''}".strip()})
                banner_signals.append(("nmap_os", f"{os_name} {os_version or ''}"))
            for svc in p.get("services") or []:
                prod = str(svc.get("product") or "").strip()
                ver = str(svc.get("version") or "").strip()
                cpe = str(svc.get("cpe") or "").strip()
                if prod:
                    if not product:
                        product = prod
                    banner_signals.append(("nmap_service_banner", f"{prod} {ver} {cpe}".strip()))
                    evidence.append({"source": "nmap", "signal": "service_product", "value": f"{prod} {ver}".strip()})
        elif chk.tool == "ssh-audit":
            banner = str(p.get("banner") or p.get("software") or "").strip()
            if banner:
                banner_signals.append(("ssh_banner", banner))
                evidence.append({"source": "ssh-audit", "signal": "ssh_banner", "value": banner})
                if "ubuntu" in banner.lower():
                    os_name = os_name or "Ubuntu Linux"
                elif "debian" in banner.lower():
                    os_name = os_name or "Debian Linux"
                elif "windows" in banner.lower():
                    os_name = os_name or "Windows"
        elif chk.tool in ("testssl.sh", "openssl"):
            srv_hdr = str(p.get("server_header") or p.get("http_server") or "").strip()
            if srv_hdr:
                banner_signals.append(("http_server_header", srv_hdr))
                evidence.append({"source": chk.tool, "signal": "http_server_header", "value": srv_hdr})

    if meta.get("banner"):
        banner_signals.append(("metadata_banner", str(meta["banner"])))
        evidence.append({"source": "metadata", "signal": "banner", "value": str(meta["banner"])})

    # 1. Evaluate product/OS/banner signatures (strongest signals)
    for sig_src, sig_text in banner_signals:
        for rx, info in _PRODUCT_SIGNATURES:
            if rx.search(sig_text):
                category = info["category"]
                subtype = info.get("subtype", category.value)
                if info.get("manufacturer") and not manufacturer:
                    manufacturer = info["manufacturer"]
                if info.get("product") and not product:
                    product = info["product"]
                basis = "observed" if sig_src in ("nmap_os", "nmap_service_banner") else "inferred"
                confidence = 0.88 if basis == "observed" else 0.72
                evidence.append({"source": sig_src, "signal": "signature_match", "value": f"{category.value}:{subtype}"})
                break
        if category != InfrastructureCategory.UNKNOWN:
            break

    # 2. Evaluate MAC OUI vendor evidence if still unknown or to enrich manufacturer
    oui_vendor, oui_cat, oui_sub = _lookup_mac_oui(mac_val)
    if oui_vendor:
        if not manufacturer:
            manufacturer = oui_vendor
        evidence.append({"source": "mac_oui", "signal": "vendor_oui", "value": f"{mac_val} -> {oui_vendor}"})
        if category == InfrastructureCategory.UNKNOWN and oui_cat is not None:
            category = oui_cat
            subtype = oui_sub or oui_cat.value
            basis = "inferred"
            confidence = 0.65

    # 3. Cloud-managed resource signal (explicit cloud provider metadata, never port-only)
    if category == InfrastructureCategory.UNKNOWN and cloud_provider and deployment_model in ("cloud", "multi_cloud", "hybrid"):
        category = InfrastructureCategory.CLOUD_MANAGED_RESOURCE
        subtype = f"{cloud_provider.lower()}_managed"
        manufacturer = manufacturer or cloud_provider
        basis = "inferred"
        confidence = 0.60
        evidence.append({"source": "cloud_metadata", "signal": "cloud_provider", "value": cloud_provider})

    # 4. Generic OS-only server fallback (only when actual OS fingerprint/banner was observed, NEVER port-only)
    if category == InfrastructureCategory.UNKNOWN and os_name:
        os_l = os_name.lower()
        if any(k in os_l for k in ("linux", "ubuntu", "debian", "rhel", "centos", "windows server", "freebsd")):
            category = InfrastructureCategory.VIRTUAL_SERVER if deployment_model in ("cloud", "multi_cloud") else InfrastructureCategory.PHYSICAL_SERVER
            subtype = "os_detected_server"
            basis = "inferred"
            confidence = 0.55

    return InfrastructureProfile(
        ip=ip_val,
        hostname=hostname_val,
        fqdn=fqdn_val,
        mac_address=mac_val,
        manufacturer=manufacturer,
        product=product,
        model=model,
        os_name=os_name,
        os_version=os_version,
        firmware_version=firmware_version,
        infrastructure_category=category,
        infrastructure_subtype=subtype,
        deployment_type=deployment_model or "on_premises",
        classification_basis=basis,
        confidence=round(confidence, 2),
        evidence=evidence,
        service_types=service_types,
    )


# Backward-compatible re-exports
from .engine import classify_asset_type, identify_asset_type, resolve_hostname  # noqa: E402

__all__ = [
    "DEFAULT_PORT_PROTOCOL_MAP",
    "MAC_OUI_VENDORS",
    "build_infrastructure_profile",
    "classify_asset_type",
    "identify_asset_type",
    "resolve_hostname",
]
