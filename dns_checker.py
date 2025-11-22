#!/usr/bin/env python3
"""
DNS Security Checker
Checks DNS configuration for security vulnerabilities and best practices.

Author: Security Tools
License: MIT
"""

import dns.resolver
import dns.zone
import dns.query
import dns.dnssec
import socket
import argparse
from colorama import Fore, Style, init
import json

init(autoreset=True)


class DNSSecurityChecker:
    def __init__(self, domain, verbose=False):
        self.domain = domain
        self.verbose = verbose
        self.results = {
            'domain': domain,
            'checks': [],
            'vulnerabilities': [],
            'warnings': [],
            'passed': []
        }

    def check_dnssec(self):
        """Check if DNSSEC is enabled"""
        print(f"{Fore.CYAN}[*] Checking DNSSEC...")

        try:
            resolver = dns.resolver.Resolver()
            resolver.use_edns(0, dns.flags.DO, 4096)

            # Query for DNSKEY records
            try:
                dnskey = resolver.resolve(self.domain, 'DNSKEY')
                self.results['passed'].append({
                    'check': 'DNSSEC',
                    'status': 'ENABLED',
                    'message': 'DNSSEC is properly configured'
                })
                print(f"{Fore.GREEN}[+] DNSSEC is enabled")
                return True
            except dns.resolver.NoAnswer:
                self.results['warnings'].append({
                    'check': 'DNSSEC',
                    'status': 'DISABLED',
                    'message': 'DNSSEC is not enabled',
                    'recommendation': 'Enable DNSSEC to prevent DNS spoofing attacks'
                })
                print(f"{Fore.YELLOW}[!] DNSSEC is not enabled")
                return False

        except Exception as e:
            if self.verbose:
                print(f"{Fore.RED}[!] Error checking DNSSEC: {e}")
            return False

    def check_spf(self):
        """Check SPF record"""
        print(f"{Fore.CYAN}[*] Checking SPF record...")

        try:
            resolver = dns.resolver.Resolver()
            txt_records = resolver.resolve(self.domain, 'TXT')

            spf_found = False
            for record in txt_records:
                txt_value = str(record)
                if 'v=spf1' in txt_value.lower():
                    spf_found = True
                    self.results['passed'].append({
                        'check': 'SPF',
                        'status': 'CONFIGURED',
                        'record': txt_value,
                        'message': 'SPF record found'
                    })
                    print(f"{Fore.GREEN}[+] SPF record found: {txt_value}")

                    # Check for common issues
                    if '~all' in txt_value:
                        print(f"{Fore.YELLOW}[!] SPF uses SoftFail (~all) - consider HardFail (-all)")
                    elif '+all' in txt_value:
                        self.results['vulnerabilities'].append({
                            'check': 'SPF',
                            'severity': 'HIGH',
                            'issue': 'SPF allows all senders (+all)',
                            'recommendation': 'Change +all to -all to prevent email spoofing'
                        })
                        print(f"{Fore.RED}[!] CRITICAL: SPF allows all senders (+all)")

            if not spf_found:
                self.results['warnings'].append({
                    'check': 'SPF',
                    'status': 'MISSING',
                    'message': 'No SPF record found',
                    'recommendation': 'Add SPF record to prevent email spoofing'
                })
                print(f"{Fore.YELLOW}[!] No SPF record found")

        except dns.resolver.NoAnswer:
            print(f"{Fore.YELLOW}[!] No TXT records found")
        except Exception as e:
            if self.verbose:
                print(f"{Fore.RED}[!] Error checking SPF: {e}")

    def check_dmarc(self):
        """Check DMARC record"""
        print(f"{Fore.CYAN}[*] Checking DMARC record...")

        try:
            resolver = dns.resolver.Resolver()
            dmarc_domain = f"_dmarc.{self.domain}"
            txt_records = resolver.resolve(dmarc_domain, 'TXT')

            for record in txt_records:
                txt_value = str(record)
                if 'v=DMARC1' in txt_value:
                    self.results['passed'].append({
                        'check': 'DMARC',
                        'status': 'CONFIGURED',
                        'record': txt_value,
                        'message': 'DMARC record found'
                    })
                    print(f"{Fore.GREEN}[+] DMARC record found: {txt_value}")

                    # Check policy
                    if 'p=none' in txt_value.lower():
                        print(f"{Fore.YELLOW}[!] DMARC policy is 'none' - consider 'quarantine' or 'reject'")
                    elif 'p=quarantine' in txt_value.lower() or 'p=reject' in txt_value.lower():
                        print(f"{Fore.GREEN}[+] DMARC has strong policy")

                    return

            self.results['warnings'].append({
                'check': 'DMARC',
                'status': 'MISSING',
                'message': 'No DMARC record found',
                'recommendation': 'Add DMARC record to protect against email spoofing'
            })
            print(f"{Fore.YELLOW}[!] No DMARC record found")

        except dns.resolver.NXDOMAIN:
            print(f"{Fore.YELLOW}[!] No DMARC record found")
        except Exception as e:
            if self.verbose:
                print(f"{Fore.RED}[!] Error checking DMARC: {e}")

    def check_dkim(self):
        """Check for common DKIM selectors"""
        print(f"{Fore.CYAN}[*] Checking DKIM records...")

        common_selectors = [
            'default', 'google', 'k1', 'k2', 's1', 's2',
            'selector1', 'selector2', 'dkim', 'mail'
        ]

        resolver = dns.resolver.Resolver()
        found_dkim = False

        for selector in common_selectors:
            try:
                dkim_domain = f"{selector}._domainkey.{self.domain}"
                txt_records = resolver.resolve(dkim_domain, 'TXT')

                for record in txt_records:
                    txt_value = str(record)
                    if 'v=DKIM1' in txt_value or 'p=' in txt_value:
                        found_dkim = True
                        self.results['passed'].append({
                            'check': 'DKIM',
                            'status': 'CONFIGURED',
                            'selector': selector,
                            'message': f'DKIM record found for selector: {selector}'
                        })
                        print(f"{Fore.GREEN}[+] DKIM record found (selector: {selector})")

            except (dns.resolver.NXDOMAIN, dns.resolver.NoAnswer):
                continue
            except Exception as e:
                if self.verbose:
                    print(f"{Fore.YELLOW}[!] Error checking selector {selector}: {e}")

        if not found_dkim:
            self.results['warnings'].append({
                'check': 'DKIM',
                'status': 'NOT_FOUND',
                'message': 'No DKIM records found with common selectors',
                'recommendation': 'Configure DKIM to improve email deliverability'
            })
            print(f"{Fore.YELLOW}[!] No DKIM records found (checked common selectors)")

    def check_caa(self):
        """Check CAA records"""
        print(f"{Fore.CYAN}[*] Checking CAA records...")

        try:
            resolver = dns.resolver.Resolver()
            caa_records = resolver.resolve(self.domain, 'CAA')

            print(f"{Fore.GREEN}[+] CAA records found:")
            for record in caa_records:
                print(f"    {record}")
                self.results['passed'].append({
                    'check': 'CAA',
                    'status': 'CONFIGURED',
                    'record': str(record),
                    'message': 'CAA record configured'
                })

        except dns.resolver.NoAnswer:
            self.results['warnings'].append({
                'check': 'CAA',
                'status': 'MISSING',
                'message': 'No CAA records found',
                'recommendation': 'Add CAA records to control SSL/TLS certificate issuance'
            })
            print(f"{Fore.YELLOW}[!] No CAA records found")
        except Exception as e:
            if self.verbose:
                print(f"{Fore.RED}[!] Error checking CAA: {e}")

    def check_mx(self):
        """Check MX records"""
        print(f"{Fore.CYAN}[*] Checking MX records...")

        try:
            resolver = dns.resolver.Resolver()
            mx_records = resolver.resolve(self.domain, 'MX')

            print(f"{Fore.GREEN}[+] MX records found:")
            for record in mx_records:
                print(f"    {record.preference} {record.exchange}")
                self.results['passed'].append({
                    'check': 'MX',
                    'priority': record.preference,
                    'server': str(record.exchange)
                })

        except dns.resolver.NoAnswer:
            print(f"{Fore.YELLOW}[!] No MX records found")
        except Exception as e:
            if self.verbose:
                print(f"{Fore.RED}[!] Error checking MX: {e}")

    def check_ns(self):
        """Check nameserver records"""
        print(f"{Fore.CYAN}[*] Checking nameserver records...")

        try:
            resolver = dns.resolver.Resolver()
            ns_records = resolver.resolve(self.domain, 'NS')

            print(f"{Fore.GREEN}[+] Nameservers found:")
            for record in ns_records:
                print(f"    {record}")

            # Check if using multiple nameservers
            if len(list(ns_records)) < 2:
                self.results['warnings'].append({
                    'check': 'NS',
                    'severity': 'MEDIUM',
                    'issue': 'Only one nameserver configured',
                    'recommendation': 'Use at least 2 nameservers for redundancy'
                })
                print(f"{Fore.YELLOW}[!] WARNING: Only one nameserver configured")

        except Exception as e:
            if self.verbose:
                print(f"{Fore.RED}[!] Error checking NS: {e}")

    def check_zone_transfer(self):
        """Check if zone transfer is allowed"""
        print(f"{Fore.CYAN}[*] Checking zone transfer vulnerability...")

        try:
            resolver = dns.resolver.Resolver()
            ns_records = resolver.resolve(self.domain, 'NS')

            for ns in ns_records:
                ns_ip = str(ns.target)
                try:
                    # Try to get IP of nameserver
                    ns_addr = socket.gethostbyname(ns_ip.rstrip('.'))

                    # Attempt zone transfer
                    zone = dns.zone.from_xfr(dns.query.xfr(ns_addr, self.domain, timeout=5))

                    if zone:
                        self.results['vulnerabilities'].append({
                            'check': 'Zone Transfer',
                            'severity': 'HIGH',
                            'nameserver': ns_ip,
                            'issue': 'Zone transfer is allowed',
                            'recommendation': 'Disable zone transfer for unauthorized hosts'
                        })
                        print(f"{Fore.RED}[!] CRITICAL: Zone transfer allowed on {ns_ip}")

                except dns.exception.FormError:
                    print(f"{Fore.GREEN}[+] Zone transfer denied on {ns_ip}")
                except socket.gaierror:
                    if self.verbose:
                        print(f"{Fore.YELLOW}[!] Could not resolve nameserver: {ns_ip}")
                except Exception:
                    # Zone transfer denied (expected)
                    if self.verbose:
                        print(f"{Fore.GREEN}[+] Zone transfer denied on {ns_ip}")

        except Exception as e:
            if self.verbose:
                print(f"{Fore.RED}[!] Error checking zone transfer: {e}")

    def generate_report(self, output_file=None):
        """Generate security report"""
        print(f"\n{Fore.CYAN}{'='*70}")
        print(f"{Fore.CYAN}DNS Security Report: {self.domain}")
        print(f"{Fore.CYAN}{'='*70}\n")

        # Vulnerabilities
        if self.results['vulnerabilities']:
            print(f"{Fore.RED}VULNERABILITIES FOUND ({len(self.results['vulnerabilities'])}):")
            for vuln in self.results['vulnerabilities']:
                print(f"\n  [{vuln.get('severity', 'UNKNOWN')}] {vuln.get('check', 'Unknown Check')}")
                print(f"  Issue: {vuln.get('issue', vuln.get('message', 'No description'))}")
                if 'recommendation' in vuln:
                    print(f"  Fix: {vuln['recommendation']}")
            print()

        # Warnings
        if self.results['warnings']:
            print(f"{Fore.YELLOW}WARNINGS ({len(self.results['warnings'])}):")
            for warn in self.results['warnings']:
                print(f"\n  {warn.get('check', 'Unknown Check')}: {warn.get('message', 'No description')}")
                if 'recommendation' in warn:
                    print(f"  Recommendation: {warn['recommendation']}")
            print()

        # Passed checks
        if self.results['passed']:
            print(f"{Fore.GREEN}PASSED CHECKS ({len(self.results['passed'])}):")
            for check in self.results['passed']:
                print(f"  ✓ {check.get('check', 'Unknown')}: {check.get('message', check.get('status', 'OK'))}")
            print()

        # Overall score
        total_checks = len(self.results['vulnerabilities']) + len(self.results['warnings']) + len(self.results['passed'])
        if total_checks > 0:
            score = (len(self.results['passed']) / total_checks) * 100
            print(f"{Fore.WHITE}Overall Security Score: {score:.1f}%\n")

        print(f"{Fore.CYAN}{'='*70}\n")

        # Save to file
        if output_file:
            with open(output_file, 'w') as f:
                json.dump(self.results, f, indent=4)
            print(f"{Fore.GREEN}[*] Report saved to {output_file}")


def main():
    parser = argparse.ArgumentParser(
        description="DNS Security Checker - Audit DNS configuration",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python3 dns_checker.py -d example.com
  python3 dns_checker.py -d example.com -o report.json -v

Checks performed:
  - DNSSEC configuration
  - SPF, DMARC, DKIM email security
  - CAA records for SSL/TLS
  - MX and NS records
  - Zone transfer vulnerability
        """
    )

    parser.add_argument('-d', '--domain', required=True, help='Domain to check')
    parser.add_argument('-o', '--output', help='Save report to JSON file')
    parser.add_argument('-v', '--verbose', action='store_true', help='Verbose output')

    args = parser.parse_args()

    checker = DNSSecurityChecker(args.domain, verbose=args.verbose)

    # Run all checks
    checker.check_dnssec()
    checker.check_spf()
    checker.check_dmarc()
    checker.check_dkim()
    checker.check_caa()
    checker.check_mx()
    checker.check_ns()
    checker.check_zone_transfer()

    # Generate report
    checker.generate_report(output_file=args.output)


if __name__ == "__main__":
    main()
