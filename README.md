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

## ⚠️ Cost Warning

**AWS KMS keys cost approximately $1 per key per month**, regardless of usage. Keys created for testing will continue to incur charges until explicitly scheduled for deletion (with a mandatory 7-30 day waiting period).

**Important:** Delete test keys promptly to avoid unnecessary costs. Each key generated with this tool creates a billable KMS key resource.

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

## Prerequisites

- Go 1.21 or later
- AWS credentials configured (via `aws configure` or environment variables)
- IAM permissions:
  - For key generation: `kms:CreateKey`, `kms:GetPublicKey`, `kms:CreateAlias` (optional)
  - For signing: `kms:Sign`

## Limitations

1. **Message Size**: KMS limits Ed25519 raw signing to 4096 bytes. Messages larger than this cannot be signed while maintaining nkeys compatibility.
2. **Performance**: Each signing operation requires a network call to AWS KMS, adding latency compared to local signing.
3. **Cost**: AWS KMS charges ~$1/month per key plus per API call charges (CreateKey, Sign, GetPublicKey, etc.). Delete unused keys promptly to avoid ongoing charges.
4. **Network Dependency**: Signing requires connectivity to AWS KMS endpoints.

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
