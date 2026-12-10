# Security

Backend Atlas reads source code, so it is designed to be safe to run on private repositories:

- The scripts only read files. They never execute the scanned project, import its modules, or make network calls.
- `.env` files (other than `.env.example`-style templates), private keys and credential files are skipped during discovery. Only environment variable **names** are recorded.
- `build.py` redacts public IP addresses, AWS account ids and token-shaped strings from the curated overlay and reports where it did so.
- The generated `index.html` contains whatever the scan and overlay contain. Review it before publishing it anywhere public.

## Reporting a vulnerability

If you find a way the scanner could leak a secret or execute code, please report it privately through GitHub's **Report a vulnerability** button on the Security tab rather than opening a public issue. You will get a reply within a few days.
