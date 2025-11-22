# DNS Security Checker

Comprehensive DNS security audit tool checking for vulnerabilities and best practices.

## Features
- DNSSEC validation
- SPF, DMARC, DKIM email security
- CAA record verification
- MX and NS record analysis
- Zone transfer vulnerability testing
- Security score calculation
- JSON report generation

## Installation
```bash
pip install dnspython colorama
```

## Usage
```bash
# Check domain security
python3 dns_checker.py -d example.com

# Save report to JSON
python3 dns_checker.py -d example.com -o report.json -v
```

## Security Checks
- **DNSSEC**: DNS spoofing protection
- **SPF**: Email sender validation
- **DMARC**: Email authentication policy
- **DKIM**: Email signature validation
- **CAA**: SSL/TLS certificate authority control
- **Zone Transfer**: Unauthorized transfer prevention

## Output
- Vulnerabilities (Critical/High/Medium)
- Warnings for missing records
- Passed security checks
- Overall security score (%)
- Detailed recommendations

## Use Cases
- Domain security audit
- Email deliverability
- SSL/TLS configuration
- Compliance verification

## License
MIT License
