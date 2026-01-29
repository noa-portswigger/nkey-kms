// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 nkeys-kms contributors

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"flag"
	"fmt"
	"log"
	"os"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/nats-io/nkeys"
)

func usage() {
	log.Fatalf(`Usage: nkeys-kms [options]
    -gen <type>           Generate KMS-backed key for [user|account|server|cluster|operator]
    -sign <file>          Sign <file> with -keyid <kms-key-id>
    -keyid <id>           KMS Key ID or alias (for signing)
    -region <region>      AWS region (default: from AWS config/env)
    -alias <alias>        Key alias (optional, for key generation)

Note: This tool creates asymmetric KMS keys using Ed25519 (ECC_NIST_EDWARDS25519).
As KMS provides no API to export private keys, all signing operations are delegated to KMS.
Only the public key is retrieved and returned in nkey format.
`)
}

func main() {
	var keyType = flag.String("gen", "", "Generate KMS-backed key for <type>")
	var signFile = flag.String("sign", "", "Sign <file> with -keyid <kms-key-id>")
	var keyID = flag.String("keyid", "", "KMS Key ID or alias")
	var region = flag.String("region", "", "AWS region")
	var alias = flag.String("alias", "", "Key alias")

	log.SetFlags(0)
	log.SetOutput(os.Stdout)

	flag.Usage = usage
	flag.Parse()

	// Sign operation
	if *signFile != "" {
		if *keyID == "" {
			log.Fatalf("Sign requires a KMS key ID via -keyid <id>")
		}
		sign(context.Background(), *signFile, *keyID, *region)
		return
	}

	// Generate key operation
	if *keyType != "" {
		// Get the prefix byte for the requested key type
		prefix, err := preForType(*keyType)
		if err != nil {
			log.Fatal(err)
		}

		// Create the KMS asymmetric key and get the public key in nkey format
		keyID, nkeyPublic, err := createKMSAsymmetricKey(context.Background(), prefix, *region, *alias)
		if err != nil {
			log.Fatal(err)
		}

		// Output the nkey-formatted public key and KMS Key ID
		log.Printf("%s", nkeyPublic)
		log.Printf("KMS Key ID: %s", keyID)
		return
	}

	usage()
}

func sign(ctx context.Context, filename, keyID, region string) {
	// Read the file content
	content, err := os.ReadFile(filename)
	if err != nil {
		log.Fatal(err)
	}

	// KMS has a 4096 byte limit for raw message signing with Ed25519
	// Ed25519ph (pre-hashed variant) is incompatible with nkeys verification
	if len(content) > 4096 {
		log.Fatalf("Message size (%d bytes) exceeds KMS limit of 4096 bytes for Ed25519 signing.\n"+
			"KMS Ed25519ph (pre-hashed) signatures are incompatible with nkeys verification.\n"+
			"Please sign messages smaller than 4096 bytes.", len(content))
	}

	// Load AWS configuration
	var cfg aws.Config
	if region != "" {
		cfg, err = config.LoadDefaultConfig(ctx, config.WithRegion(region))
	} else {
		cfg, err = config.LoadDefaultConfig(ctx)
	}
	if err != nil {
		log.Fatalf("failed to load AWS config: %v", err)
	}

	// Create KMS client
	client := kms.NewFromConfig(cfg)

	// Sign the content with KMS using pure Ed25519
	signInput := &kms.SignInput{
		KeyId:            aws.String(keyID),
		Message:          content,
		MessageType:      types.MessageTypeRaw,
		SigningAlgorithm: "ED25519_SHA_512",
	}

	signOutput, err := client.Sign(ctx, signInput)
	if err != nil {
		log.Fatalf("failed to sign with KMS: %v", err)
	}

	// Output the signature in base64 RawURL encoding (same format as nk)
	signature := base64.RawURLEncoding.EncodeToString(signOutput.Signature)
	log.Printf("%s", signature)
}

func preForType(keyType string) (nkeys.PrefixByte, error) {
	switch keyType {
	case "user":
		return nkeys.PrefixByteUser, nil
	case "account":
		return nkeys.PrefixByteAccount, nil
	case "server":
		return nkeys.PrefixByteServer, nil
	case "cluster":
		return nkeys.PrefixByteCluster, nil
	case "operator":
		return nkeys.PrefixByteOperator, nil
	default:
		return 0, fmt.Errorf("invalid key type: %s (must be one of: user, account, server, cluster, operator)", keyType)
	}
}

func createKMSAsymmetricKey(ctx context.Context, prefix nkeys.PrefixByte, region, alias string) (string, string, error) {
	// Load AWS configuration
	var cfg aws.Config
	var err error
	if region != "" {
		cfg, err = config.LoadDefaultConfig(ctx, config.WithRegion(region))
	} else {
		cfg, err = config.LoadDefaultConfig(ctx)
	}
	if err != nil {
		return "", "", fmt.Errorf("failed to load AWS config: %w", err)
	}

	// Create KMS client
	client := kms.NewFromConfig(cfg)

	// Create a customer managed asymmetric KMS key with Ed25519
	// Using ECC_NIST_EDWARDS25519 as specified by the user
	createKeyInput := &kms.CreateKeyInput{
		KeySpec:     "ECC_NIST_EDWARDS25519",
		KeyUsage:    types.KeyUsageTypeSignVerify,
		Description: aws.String(fmt.Sprintf("nkeys-%s signing key", prefix.String())),
	}

	createKeyOutput, err := client.CreateKey(ctx, createKeyInput)
	if err != nil {
		return "", "", fmt.Errorf("failed to create KMS key: %w", err)
	}

	keyID := *createKeyOutput.KeyMetadata.KeyId

	// Create an alias if requested
	if alias != "" {
		aliasName := alias
		if len(aliasName) < 6 || aliasName[:6] != "alias/" {
			aliasName = "alias/" + aliasName
		}
		_, err = client.CreateAlias(ctx, &kms.CreateAliasInput{
			AliasName:   aws.String(aliasName),
			TargetKeyId: aws.String(keyID),
		})
		if err != nil {
			// Don't fail if alias creation fails, just warn
			log.Printf("Warning: failed to create alias: %v", err)
		}
	}

	// Get the public key from KMS
	getPublicKeyInput := &kms.GetPublicKeyInput{
		KeyId: aws.String(keyID),
	}

	getPublicKeyOutput, err := client.GetPublicKey(ctx, getPublicKeyInput)
	if err != nil {
		return "", "", fmt.Errorf("failed to get public key from KMS: %w", err)
	}

	// The public key is in DER format (SubjectPublicKeyInfo)
	// We need to extract the raw 32-byte Ed25519 public key
	publicKeyBytes, err := extractEd25519PublicKey(getPublicKeyOutput.PublicKey)
	if err != nil {
		return "", "", fmt.Errorf("failed to extract Ed25519 public key: %w", err)
	}

	// Encode the public key in nkey format
	nkeyPublic, err := nkeys.Encode(prefix, publicKeyBytes)
	if err != nil {
		return "", "", fmt.Errorf("failed to encode public key in nkey format: %w", err)
	}

	return keyID, string(nkeyPublic), nil
}

// extractEd25519PublicKey extracts the raw 32-byte Ed25519 public key from DER format
func extractEd25519PublicKey(derBytes []byte) ([]byte, error) {
	// Try to parse as DER-encoded SubjectPublicKeyInfo
	pubKeyInterface, err := x509.ParsePKIXPublicKey(derBytes)
	if err != nil {
		// If that fails, try PEM decoding first
		block, _ := pem.Decode(derBytes)
		if block != nil {
			pubKeyInterface, err = x509.ParsePKIXPublicKey(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("failed to parse public key: %w", err)
			}
		} else {
			return nil, fmt.Errorf("failed to parse public key: %w", err)
		}
	}

	// For Ed25519, x509.ParsePKIXPublicKey returns ed25519.PublicKey
	// which is a type alias for []byte (32 bytes)
	switch pubKey := pubKeyInterface.(type) {
	case ed25519.PublicKey:
		// Ed25519 public key (type alias for []byte)
		if len(pubKey) != 32 {
			return nil, fmt.Errorf("invalid Ed25519 public key length: %d (expected 32)", len(pubKey))
		}
		return []byte(pubKey), nil
	default:
		return nil, fmt.Errorf("unexpected public key type: %T (expected ed25519.PublicKey)", pubKeyInterface)
	}
}
