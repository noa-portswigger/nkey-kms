# nkeys-kms

A Go tool for managing nkeys (NATS Ed25519 keys) backed by AWS KMS.

## Overview

This tool provides KMS-backed alternatives to `nk` commands from the [nats-io/nkeys](https://github.com/nats-io/nkeys) repository, with private keys permanently secured in AWS KMS.

**Supported Operations:**
- ✅ **Key Generation** (`-gen`) - Create Ed25519 key pairs in KMS, output nkey-formatted public key
- ✅ **Signing** (`-sign`) - Sign files using KMS-backed keys, output nkeys-compatible signatures

**Security Model:**
- Creates asymmetric Ed25519 key pairs in AWS KMS (using `ECC_NIST_EDWARDS25519` key spec)
- As KMS has no API to retrieve the private key information, this reduces the risk for attacks involving key exfiltration substantially
- Only public keys are retrieved and encoded in nkey format
- All signing operations are delegated to AWS KMS HSMs

This approach leverages AWS KMS's security controls, including IAM-based access control, CloudTrail audit logging, and FIPS 140-2 validated HSMs for key material protection.

## Features

- 🔐 **Reduced Exfiltration Risk**: Private keys stored in KMS HSMs without export API
- ✅ **Full Compatibility**: Signatures verify with standard `nk -verify` and nkeys library
- 🔑 **Key Generation**: Create Ed25519 key pairs for user, account, server, cluster, or operator
- ✍️ **Signing**: Sign files up to 4096 bytes with KMS-backed keys

## Installation

```bash
go build -o nkeys-kms
```

## Quick Start

```bash
# 1. Generate a user key
./nkeys-kms -gen user -alias my-nats-user

# Output:
# UA2IOIKDLOMCXDWMLFR2SSSTHK3CEBAV24MDX4BHDA45FCTAQAMRXPB5
# KMS Key ID: 12345678-1234-1234-1234-123456789012

# 2. Sign a file
echo "Hello NATS" > message.txt
./nkeys-kms -sign message.txt -keyid alias/my-nats-user

# Output:
# Po_o8NrXKw83A7Xmw_btLoxja3AWA8NPPxfFynVPsXqMwMSeukS1urKXAYFGHrpL4fvFPFQZWOjMEt7ggpnqBQ

# 3. Verify with nk tool (save public key and signature first)
nk -verify message.txt -pubin pubkey.txt -sigfile signature.txt
# Verified OK
```

## Usage

### Generate a key

```bash
nkeys-kms -gen <type> [options]
```

### Sign a file

```bash
nkeys-kms -sign <file> -keyid <kms-key-id> [options]
```

### Options

- `-gen <type>` - Generate KMS-backed key for type
  - Types: `user`, `account`, `server`, `cluster`, `operator`
- `-sign <file>` - Sign a file with KMS-backed key
- `-keyid <id>` - KMS Key ID or alias (required for signing)
- `-region <region>` - AWS region (optional, defaults to AWS config/environment)
- `-alias <alias>` - Key alias (optional, for key generation)

### Examples

#### Generate a user key:
```bash
nkeys-kms -gen user
```

Output:
```
UA2IOIKDLOMCXDWMLFR2SSSTHK3CEBAV24MDX4BHDA45FCTAQAMRXPB5
KMS Key ID: 12345678-1234-1234-1234-123456789012
```

#### Generate an account key with alias:
```bash
nkeys-kms -gen account -alias nats-prod-account
```

#### Generate a server key in a specific region:
```bash
nkeys-kms -gen server -region us-west-2
```

#### Sign a file:
```bash
# Using Key ID
nkeys-kms -sign data.txt -keyid 12345678-1234-1234-1234-123456789012

# Using alias
nkeys-kms -sign data.txt -keyid alias/nats-prod-account
```

Output:
```
XYZ123ABC456...
```

The signature is output in base64 RawURL encoding (same format as `nk -sign`).

## Output

The tool outputs two pieces of information:

1. **Public Key** - The nkey-formatted public key (can be shared publicly)
2. **KMS Key ID** - The ID of the KMS key (needed for signing operations)

Example output:
```
UABC123DEF456GHI789JKL012MNO345PQR678STU901VWX234YZA567BCD890
KMS Key ID: 12345678-1234-1234-1234-123456789012
```

## Comparison with `nk`

| Operation | `nk` (Local Keys) | `nkeys-kms` (KMS-backed) |
|-----------|-------------------|---------------------------|
| **Key Generation** | `nk -gen user`<br/>Outputs seed with private key | `nkeys-kms -gen user`<br/>Outputs public key + KMS Key ID |
| **Key Storage** | Local file (SUABC...seed) | AWS KMS HSM (no export API) |
| **Signing** | `nk -sign file -inkey seed`<br/>Uses local private key | `nkeys-kms -sign file -keyid <id>`<br/>Delegates to KMS |
| **Key Protection** | Filesystem permissions | KMS IAM policies + HSM |
| **Verification** | `nk -verify` works | `nk -verify` works (same format) |
| **Message Size** | No limit | ≤ 4096 bytes (KMS limit) |

## Architecture

```
┌─────────────────────────────────┐
│      AWS KMS                     │
│  ┌────────────────────────────┐ │
│  │  Ed25519 Private Key       │ │  ◄── No export API available
│  │  (in HSM)                  │ │
│  └────────────────────────────┘ │
│              │                   │
│              │ Sign API          │
│              ▼                   │
│  ┌────────────────────────────┐ │
│  │  Ed25519 Public Key        │ │  ◄── Retrieved during creation
│  │  (DER encoded)             │ │
│  └────────────────────────────┘ │
└─────────────────────────────────┘
                │
                │ Encoded as nkey
                ▼
        UA2IOIKDLOM...
```

This provides:
- ✅ Reduced key exfiltration risk - KMS provides no API to export private keys
- ✅ Full Ed25519 compatibility with nkeys ecosystem
- ✅ Standard nkey public key format
- ✅ KMS security controls (CloudTrail audit logs, IAM access control, key policies)
- ⚠️  Signing requires KMS API call (network latency)
- ⚠️  Message size limited to 4096 bytes (KMS restriction for Ed25519 compatibility)

## Signing and Verification

### Signing with KMS

Use the built-in `-sign` command:

```bash
nkeys-kms -sign myfile.txt -keyid <kms-key-id>
```

The signature is output in base64 RawURL encoding, fully compatible with the nkeys ecosystem.

**Important Message Size Limitation:**

AWS KMS has a **4096 byte limit** for raw message signing with Ed25519. Messages larger than 4096 bytes cannot be signed in a way that's compatible with nkeys verification.

- **Messages ≤ 4096 bytes**: ✅ Signed using pure Ed25519, fully compatible with `nk -verify`
- **Messages > 4096 bytes**: ❌ Tool will fail with error message

**Why this limitation exists:**

KMS only accepts messages ≤4096 bytes for raw Ed25519 signing. For larger messages, KMS requires using Ed25519ph (pre-hashed), which produces incompatible signatures. Since nkeys uses pure Ed25519, signatures from Ed25519ph would fail verification. Therefore, this tool rejects messages >4096 bytes to maintain compatibility.

### Verifying Signatures

The signature can be verified using the nkey-formatted public key with the standard nkeys library:

```go
import "github.com/nats-io/nkeys"

// Verify a signature
func verify(publicKey string, data []byte, signature []byte) error {
    kp, err := nkeys.FromPublicKey(publicKey)
    if err != nil {
        return err
    }
    return kp.Verify(data, signature)
}
```

Or using the original `nk` tool:

```bash
nk -verify myfile.txt -pubin pubkey.txt -sigfile signature.txt
```

## Security Considerations

1. **Key Generation**: Ed25519 keys are generated within AWS KMS HSMs
2. **Key Export**: AWS KMS provides no API to export private key material, reducing exfiltration risk
3. **Access Control**: AWS IAM policies and KMS key policies control who can perform signing operations
4. **Audit Trail**: All KMS API calls are logged to AWS CloudTrail for security monitoring
5. **Compliance**: KMS uses FIPS 140-2 validated HSMs (Level 2 overall, Level 3 in some regions)
6. **Threat Model**: This approach mitigates risks from compromised application hosts but does not protect against AWS account compromise or malicious IAM principals with signing permissions

## Prerequisites

- Go 1.21 or later
- AWS credentials configured (via `aws configure` or environment variables)
- IAM permissions:
  - For key generation: `kms:CreateKey`, `kms:GetPublicKey`, `kms:CreateAlias` (optional)
  - For signing: `kms:Sign`

## AWS KMS Key Spec

This tool uses the `ECC_NIST_EDWARDS25519` key spec, which provides:
- Ed25519 elliptic curve (Curve25519)
- 128-bit security level
- Fast signature generation and verification
- Native compatibility with nkeys ecosystem

## Limitations

1. **Message Size**: KMS limits Ed25519 raw signing to 4096 bytes. Messages larger than this cannot be signed while maintaining nkeys compatibility.
2. **Performance**: Each signing operation requires a network call to AWS KMS, adding latency compared to local signing.
3. **Cost**: AWS KMS charges per API call (CreateKey, Sign, GetPublicKey, etc.)
4. **Network Dependency**: Signing requires connectivity to AWS KMS endpoints.

## When to Use This Tool

**Use nkeys-kms when:**
- ✅ Your threat model includes compromised application hosts
- ✅ Compliance requirements mandate centralized key management
- ✅ You need centralized audit trails of signing operations
- ✅ You're signing small messages (≤ 4096 bytes)
- ✅ Your security policy requires HSM-backed keys

**Use regular nk when:**
- ✅ You need to sign messages larger than 4096 bytes
- ✅ Low latency is critical for your use case
- ✅ You're working in offline/air-gapped environments
- ✅ Filesystem-level key protection is sufficient for your threat model
- ✅ You want to minimize AWS service dependencies

## Future Enhancements

Potential future features:
- ✅ ~~Sign operations using KMS-backed keys~~ (implemented)
- Verify signatures using the public key
- Extract public key from KMS key ID
- List and manage KMS-backed nkeys
- Integration with NATS for authentication
- Automatic key rotation support

## License

Copyright 2026 nkeys-kms contributors

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
