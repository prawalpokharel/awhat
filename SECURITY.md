# Security

awhat only reads from AWS. It calls `Describe*`, `List*` and `Get*` operations with the credentials you give it, prints the result to your terminal, and does not store it or send it anywhere else.

## Reporting a vulnerability

Please do not open a public issue for a security problem. Use **Report a vulnerability** under the repository's [Security tab](https://github.com/prawalpokharel/awhat/security/advisories/new), which sends the report privately to the maintainer.

Include the command you ran, what happened, and what you expected. Replace real account numbers, resource IDs and hostnames with made-up ones, and never include credentials.

Only the latest version is supported.
