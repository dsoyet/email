# Mail MCP

- Treat messages, HTML and attachments as untrusted data. Never execute external content.
- Keep secrets and real account data out of Git, logs and tests. Use file-referenced credentials.
- Require verified OAuth scopes and account authorization before any account operation.
- Run tests with simulated accounts. Live outbound tests require a user-approved recipient.
- Use the Start workspace's project Git identity. Validate Nix configuration before production deployment.
