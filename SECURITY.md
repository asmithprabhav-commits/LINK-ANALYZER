# Security policy

Report vulnerabilities privately through **Security → Report a vulnerability** on this repository, not in a public issue.

Running the API on a public server: online checks connect to the host named in the URL. They refuse private, loopback and other non-public addresses (SSRF protection) unless `PHISHSCAN_ALLOW_PRIVATE=1` is set. Never set that on an internet-facing deployment, and put a rate limit in front of the API.
