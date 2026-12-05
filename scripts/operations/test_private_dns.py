#!/usr/bin/env python3
"""
Test script to verify private DNS resolution for public entry names.

This script checks that register.<domain> and iam.<domain> resolve to the
private Main support address when queried from within the VPC.
"""

import argparse
import ipaddress
import socket
import sys
from pathlib import Path

# Add the project root to the path so we can import kit modules
KIT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(KIT_ROOT / 'scripts/operations'))
sys.path.insert(0, str(KIT_ROOT / 'scripts/implementation'))

import kit_environments as ke


def test_private_dns_resolution(domain, support_ip):
    """Test that register.<domain> and iam.<domain> resolve to the private support IP."""
    address = ipaddress.ip_address(support_ip)
    if address.version != 4 or not any(address in ipaddress.ip_network(cidr) for cidr in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16')):
        raise ValueError('Expected an RFC1918 Main support address')
    test_hosts = [f'register.{domain}', f'iam.{domain}']

    print(f"Testing private DNS resolution for domain: {domain}")
    print(f"Expected private IP: {support_ip}")
    print("-" * 50)

    all_passed = True

    for host in test_hosts:
        try:
            # Resolve the hostname
            addresses = socket.getaddrinfo(host, 443, type=socket.SOCK_STREAM)
            resolved_ips = [addr[4][0] for addr in addresses]

            print(f"{host}:")
            print(f"  Resolved IPs: {resolved_ips}")

            # Check if the private support IP is in the resolved addresses
            if set(resolved_ips) == {support_ip}:
                print(f"  ✓ PASS: Resolves to private IP {support_ip}")
            else:
                print(f"  ✗ FAIL: Does not resolve to private IP {support_ip}")
                all_passed = False

        except socket.gaierror as e:
            print(f"{host}:")
            print(f"  ✗ FAIL: Could not resolve hostname - {e}")
            all_passed = False

        print()

    return all_passed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--domain', required=True, help='The environment domain (e.g., example-rdi.sandbox.example.org)')
    parser.add_argument('--support-ip', required=True, help='The private IP address of the Main support host')

    args = parser.parse_args()

    print("Private DNS Resolution Test")
    print("=" * 50)

    success = test_private_dns_resolution(args.domain, args.support_ip)

    if success:
        print("✓ Resolution checks passed. This alone does not prove VPC location or hosted-zone ownership.")
        return 0
    else:
        print("✗ Some tests failed!")
        return 1


if __name__ == '__main__':
    sys.exit(main())
