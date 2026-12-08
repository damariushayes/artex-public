# UDS Wire Contract

- Framing: Length-prefixed JSON-RPC 2.0 payloads over Unix Domain Sockets with mutual handshake/HMAC verification and OS peer credential checks.
- Digest Verification: Verifies ContractDigest consistency via ./scripts/verify_uds_contract.py.
- Socket Path Constraint: Keep Unix domain socket paths short (less than or equal to 104 bytes on macOS sockaddr_un.sun_path) to prevent EINVAL on connect().
