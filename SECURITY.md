# Security Policy
## Supported versions
Security fixes are made for the latest release and the current default branch. Older releases may not receive security updates; upgrade to the latest release before reporting an issue when practical.
## Reporting a vulnerability
Please report suspected vulnerabilities privately through GitHub's private vulnerability reporting for this repository: open the **Security** tab, select **Advisories**, then **Report a vulnerability**.
If private reporting is unavailable, open a public issue asking for a private reporting channel. Do not include exploit details, proof-of-concept code, credentials, or other sensitive information in a public issue.
Include, when possible:
- The affected procmon version, commit, and component (`procmon`, `procmon-api`, or packaging).
- The operating system, kernel, and relevant configuration.
- A description of the security impact and conditions needed to reproduce it.
- A minimal reproduction or proof of concept, shared only in the private report.
Please allow maintainers a reasonable opportunity to investigate and prepare a fix before publicly disclosing the issue. We will make reasonable efforts to acknowledge reports, investigate their impact, and coordinate disclosure, but cannot guarantee a response or resolution time. There is currently no bug bounty program.
## Scope
Reports are in scope when they demonstrate a security impact in procmon or procmon-api, such as unauthorized access to API data, authentication or authorization bypass, exposure of secrets, or a vulnerability in the collector that crosses a security boundary.
Issues that depend solely on insecure local configuration, require already-compromised host/root access, or affect unsupported third-party components without a procmon-specific security impact are generally out of scope. Please still report uncertain cases privately so they can be assessed.
