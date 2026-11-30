from __future__ import annotations

import ipaddress
import socket
from collections.abc import Callable

from cryptoinv_agent.config.models import ScopeConfig
from .models import ExclusionSpec, ScopeDecision, TargetSpec

ResolverFn = Callable[[str], list[str]]


def default_dns_resolver(hostname: str) -> list[str]:
    infos = socket.getaddrinfo(hostname, None, proto=socket.IPPROTO_TCP)
    seen: list[str] = []
    for info in infos:
        addr = str(info[4][0])
        if addr not in seen:
            seen.append(addr)
    return seen


class ScopeEnforcer:
    def __init__(
        self,
        config: ScopeConfig,
        exclusions: list[ExclusionSpec] | None = None,
        resolver: ResolverFn = default_dns_resolver,
    ) -> None:
        self._cidrs = [ipaddress.ip_network(c, strict=False) for c in config.allowed_cidrs]
        self._domains = [d.lower().lstrip(".") for d in config.allowed_domains]
        self._allow_cidr_discovery = config.allow_cidr_discovery
        self._discovery_ports = list(config.discovery_ports)
        self._exclusions = list(exclusions or [])
        self._resolver = resolver

    def _is_excluded(self, host: str | None, ips: list[str]) -> str | None:
        for ex in self._exclusions:
            if ex.host and host and host.lower() == ex.host.lower():
                return f"Excluded host ({ex.reason})"
            if ex.address and ex.address in ips:
                return f"Excluded address {ex.address} ({ex.reason})"
            if ex.cidr:
                net = ipaddress.ip_network(ex.cidr, strict=False)
                for ip_str in ips:
                    if ipaddress.ip_address(ip_str) in net:
                        return f"Excluded CIDR {ex.cidr} ({ex.reason})"
        return None

    def _domain_allowed(self, hostname: str) -> bool:
        if not self._domains:
            return False
        low = hostname.lower().rstrip(".")
        return any(low == dom or low.endswith(f".{dom}") for dom in self._domains)

    def _ip_allowed(self, ip_str: str) -> bool:
        ip_obj = ipaddress.ip_address(ip_str)
        return any(ip_obj in net for net in self._cidrs)

    def evaluate(self, target: TargetSpec) -> list[ScopeDecision]:
        ports = target.ports or list(self._discovery_ports)

        if target.cidr:
            if not self._allow_cidr_discovery:
                return [
                    ScopeDecision(
                        source_asset_id=target.source_asset_id,
                        target_input=target.cidr,
                        in_scope=False,
                        status="out_of_scope",
                        reason="CIDR discovery is disabled in agent configuration.",
                    )
                ]
            net = ipaddress.ip_network(target.cidr, strict=False)
            decisions: list[ScopeDecision] = []
            for host_ip in net.hosts():
                ip_str = str(host_ip)
                ex_reason = self._is_excluded(None, [ip_str])
                if ex_reason:
                    decisions.append(
                        ScopeDecision(
                            source_asset_id=target.source_asset_id,
                            target_input=ip_str,
                            in_scope=False,
                            status="excluded",
                            reason=ex_reason,
                            resolved_ips=[ip_str],
                        )
                    )
                elif not self._ip_allowed(ip_str):
                    decisions.append(
                        ScopeDecision(
                            source_asset_id=target.source_asset_id,
                            target_input=ip_str,
                            in_scope=False,
                            status="out_of_scope",
                            reason=f"Address {ip_str} is outside allowed_cidrs.",
                            resolved_ips=[ip_str],
                        )
                    )
                else:
                    decisions.append(
                        ScopeDecision(
                            source_asset_id=target.source_asset_id,
                            target_input=ip_str,
                            in_scope=True,
                            status="in_scope",
                            reason="CIDR host within allow-list.",
                            resolved_ips=[ip_str],
                            ports=ports,
                            sni=target.sni,
                        )
                    )
            return decisions

        if target.address:
            ip_str = target.address
            ex_reason = self._is_excluded(None, [ip_str])
            if ex_reason:
                return [
                    ScopeDecision(
                        source_asset_id=target.source_asset_id,
                        target_input=ip_str,
                        in_scope=False,
                        status="excluded",
                        reason=ex_reason,
                        resolved_ips=[ip_str],
                    )
                ]
            if not self._ip_allowed(ip_str):
                return [
                    ScopeDecision(
                        source_asset_id=target.source_asset_id,
                        target_input=ip_str,
                        in_scope=False,
                        status="out_of_scope",
                        reason=f"Address {ip_str} is outside allowed_cidrs.",
                        resolved_ips=[ip_str],
                    )
                ]
            return [
                ScopeDecision(
                    source_asset_id=target.source_asset_id,
                    target_input=ip_str,
                    in_scope=True,
                    status="in_scope",
                    reason="Address within allow-list.",
                    resolved_ips=[ip_str],
                    ports=ports,
                    sni=target.sni,
                )
            ]

        assert target.host is not None
        host = target.host
        if not self._domain_allowed(host):
            return [
                ScopeDecision(
                    source_asset_id=target.source_asset_id,
                    target_input=host,
                    in_scope=False,
                    status="out_of_scope",
                    reason=f"Domain {host} is not in allowed_domains.",
                )
            ]

        try:
            resolved = self._resolver(host)
        except OSError as exc:
            return [
                ScopeDecision(
                    source_asset_id=target.source_asset_id,
                    target_input=host,
                    in_scope=False,
                    status="dns_failed",
                    reason=f"DNS resolution failed for {host}: {exc}",
                )
            ]

        if not resolved:
            return [
                ScopeDecision(
                    source_asset_id=target.source_asset_id,
                    target_input=host,
                    in_scope=False,
                    status="dns_failed",
                    reason=f"DNS returned no addresses for {host}.",
                )
            ]

        ex_reason = self._is_excluded(host, resolved)
        if ex_reason:
            return [
                ScopeDecision(
                    source_asset_id=target.source_asset_id,
                    target_input=host,
                    in_scope=False,
                    status="excluded",
                    reason=ex_reason,
                    resolved_ips=resolved,
                )
            ]

        in_scope_ips = [ip for ip in resolved if self._ip_allowed(ip)]
        if not in_scope_ips:
            return [
                ScopeDecision(
                    source_asset_id=target.source_asset_id,
                    target_input=host,
                    in_scope=False,
                    status="out_of_scope",
                    reason=f"Resolved address(es) {resolved} for {host} are outside allowed_cidrs.",
                    resolved_ips=resolved,
                )
            ]

        return [
            ScopeDecision(
                source_asset_id=target.source_asset_id,
                target_input=host,
                in_scope=True,
                status="in_scope",
                reason="Hostname and resolved address within allow-list.",
                resolved_ips=in_scope_ips,
                ports=ports,
                sni=target.sni or host,
            )
        ]

    def recheck_address(self, address: str, host: str | None = None) -> bool:
        if self._is_excluded(host, [address]):
            return False
        if host and not self._domain_allowed(host):
            return False
        return self._ip_allowed(address)
