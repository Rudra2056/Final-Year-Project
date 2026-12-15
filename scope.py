"""Scan scope guard: every scanner calls check_target() before touching the network.

Rules:
  - config.LAB_NETWORKS must be set, and every network in it must be private.
  - Targets must be an IP address or CIDR (no hostnames: a name could resolve anywhere).
  - The target must lie completely inside one of the lab networks.
"""

import ipaddress

import config


class ScopeError(Exception):
    """Raised when a target is not allowed to be scanned."""


def lab_networks():
    """Parse and sanity-check config.LAB_NETWORKS."""
    if not config.LAB_NETWORKS:
        raise ScopeError("No lab network configured: set LAB_NETWORKS in config.py. "
                         "Every scan is refused until then.")
    networks = []
    for entry in config.LAB_NETWORKS:
        try:
            net = ipaddress.ip_network(entry, strict=False)
        except ValueError:
            raise ScopeError(f"LAB_NETWORKS entry is not a valid network: {entry!r}")
        if not net.is_private or net.is_loopback:
            raise ScopeError(f"LAB_NETWORKS entry {entry} is not a private lab range")
        networks.append(net)
    return networks


def check_target(target):
    """Return the target as an ip_network if it is in scope, else raise ScopeError."""
    try:
        net = ipaddress.ip_network(target.strip(), strict=False)
    except ValueError:
        raise ScopeError(f"Refused: {target!r} is not an IP address or CIDR. "
                         "Hostnames and domains are never scanned.")
    for lab in lab_networks():
        if net.version == lab.version and net.subnet_of(lab):
            return net
    raise ScopeError(f"Refused: {target} is outside the lab networks "
                     f"({', '.join(config.LAB_NETWORKS)}).")


def check_host(address):
    """Check one host address (e.g. one Nmap reported or a URL we are about to request)."""
    net = check_target(address)
    if net.num_addresses != 1:
        raise ScopeError(f"Refused: {address} is a network, expected one host")
    return str(net.network_address)
