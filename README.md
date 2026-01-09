# web-security-scanner

Technology-aware external security scanner for web applications.

Detects your stack (FastAPI, Django, Next.js, Rails, Spring, WordPress, etc.) and automatically runs relevant security checks.

## What It Does

- **Technology fingerprinting** - Identifies frameworks, servers, CDNs, and hosting platforms from headers, response bodies, and path probing
- **Smart check selection** - Only runs checks relevant to your detected stack
- **Security header analysis** - Checks for all 10 recommended security headers
- **TLS/SSL analysis** - Identifies deprecated protocols and weak ciphers
- **Sensitive path detection** - Probes 400+ technology-specific paths for exposed files, admin panels, debug endpoints, and backups
- **Severity-rated findings** - Clear prioritisation of issues (Critical, High, Medium, Low)

## Supported Technologies

| Category | Technologies |
|----------|-------------|
| Python | FastAPI, Flask, Django |
| JavaScript | Express.js, Next.js, Nuxt.js, NestJS |
| PHP | Laravel, Symfony, WordPress, Drupal, Joomla |
| Ruby | Ruby on Rails |
| Java | Spring Boot, Apache Tomcat, Jetty |
| Go | Gin, standard Go servers |
| .NET | ASP.NET, ASP.NET Core |
| Servers | Nginx, Apache, IIS |
| CDN/Proxy | Cloudflare, CloudFront, Vercel, Netlify |
| Hosting | Railway, Heroku, AWS |
| API | GraphQL, Swagger/OpenAPI |

## Requirements

- Python 3.8+
- nmap
- curl, dig, whois, openssl (usually pre-installed)
- nikto (optional, for deeper web vulnerability scanning)

### Install Dependencies

**macOS:**
```bash
brew install nmap nikto
```

**Ubuntu/Debian:**
```bash
sudo apt install nmap nikto curl dnsutils whois openssl
```

## Usage
```bash
# Basic scan
python scan.py example.com

# Skip slow checks for faster results
python scan.py --skip-udp --skip-nikto example.com

# Save report to specific directory
python scan.py -o ./reports example.com
```

## Output

Creates a timestamped report file:
```
example_com_scan_20260109_143022.txt
```

### Example Summary Output
```
============================================================
🎯 FINDINGS SUMMARY
============================================================

Total unique findings: 3
  🔴 CRITICAL: 1
  🟠 HIGH: 1
  🟡 MEDIUM: 1

🔴 CRITICAL (1):
    • Environment file exposed (/.env)

🟠 HIGH (1):
    • Swagger UI documentation exposed (/docs)

🟡 MEDIUM (1):
    • Missing 6 security headers
```

## Interpreting Results

Not sure what to do with the findings? Paste the report into Claude or ChatGPT with this prompt:

---

**Prompt:**

> I ran an external security scan on my website and got this report. Please:
>
> 1. Summarise the findings by severity (critical, high, medium, low)
> 2. Explain each issue in plain English
> 3. Tell me exactly how to fix each one, with code examples where relevant
> 4. Let me know which issues I can ignore and why
> 5. Prioritise what I should fix first
>
> My infrastructure is: [describe your stack, e.g. "Next.js on Vercel" or "FastAPI on Railway behind Cloudflare"]
>
> Here's the report:
>
> [paste report here]

---

## Limitations

- This is an **external** scanner - it only sees what's publicly accessible
- It does not test authentication, authorisation, or business logic
- It does not exploit vulnerabilities, only identifies them
- Some findings may be false positives depending on your configuration

## License

MIT