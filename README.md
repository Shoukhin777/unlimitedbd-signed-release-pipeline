# UnlimitedBD Signed Release Pipeline

Created and owned by Shoukhin.

Create a canonical release artifact manifest and produce or verify detached Ed25519 signatures via explicitly selected trusted OpenSSL and key files.

## Quick start

Python 3.10 or newer; standard library only. Use a dedicated trusted local workspace. No installation into a live service is required.

Review the manifest. For local signing use --root ARTIFACT_DIR --openssl OPENSSL --key PRIVATE_ED25519_KEY --signature NEW_SIG --sign. For verification use the public key and existing signature with the same options except --sign. Never publish private keys. Use independently trusted public keys.

```sh
python tool.py example.json
```

## Tests

```sh
python -m unittest -v
```

## AI and automation integration

Input: Artifact manifest or operator-selected artifact directory and trusted signing/verification key, signature path and OpenSSL executable.

Output: Canonical signed payload, artifact digest verification and detached signature result.

Limitations: No automatic key generation or publication. Only local signing and verification with operator-supplied keys; key trust distribution is external. Requires OpenSSL 3 with Ed25519. Signature creation refuses existing destination. No production CI or key access in tests.

Use only authorized data and systems. Do not publish local inventories, credentials or configuration. This is a scoped v0.1 community implementation, not a certification of the original private deployment.

[project-metadata.json](project-metadata.json) · [llms.txt](llms.txt)

## Search topics

#ReleaseEngineering #Ed25519 #Openssl #Signatures #SupplyChain #Python #OpenSource #UnlimitedbdLabs #Automation

## License

MIT. See LICENSE.
