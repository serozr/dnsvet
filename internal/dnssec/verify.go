package dnssec

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/miekg/dns"
)

var (
	ErrNoSignatures            = errors.New("RRset has no signatures")
	ErrNoMatchingKey           = errors.New("no DNSKEY matches any RRSIG")
	ErrSignatureNotValidAtTime = errors.New("no RRSIG is valid at the supplied time")
	ErrNoValidSignature        = errors.New("no RRSIG cryptographically validates")
)

// VerifyRRset validates an RRset against its RRSIG records and candidate DNSKEYs.
// It checks signature validity periods separately from cryptographic verification.
// DNSKEYs with a Protocol value other than 3 are ignored as signing keys.
// Returns the validating RRSIG and nil upon success, or nil and an error upon failure.
// This verifies only the supplied key/signature relationship; it does not build
// or authenticate the DNSSEC chain from a configured trust anchor.
func VerifyRRset(rrset RRset, signatures []*dns.RRSIG, keys []*dns.DNSKEY, at time.Time) (*dns.RRSIG, error) {
	if err := validateRRsetMetadata(rrset); err != nil {
		return nil, err
	}
	if len(rrset.Records) == 0 {
		return nil, errors.New("cannot verify an empty RRset")
	}
	if len(rrset.Records) > MaxRRsetRecords {
		return nil, fmt.Errorf("RRset record count %d exceeds maximum %d", len(rrset.Records), MaxRRsetRecords)
	}
	if len(signatures) > MaxRRsetSignatures {
		return nil, fmt.Errorf("signature count %d exceeds maximum %d", len(signatures), MaxRRsetSignatures)
	}
	if len(keys) > MaxValidationKeys {
		return nil, fmt.Errorf("validation key count %d exceeds maximum %d", len(keys), MaxValidationKeys)
	}
	if at.IsZero() {
		return nil, errors.New("verification time must be specified")
	}

	owner := dns.Fqdn(rrset.Name)
	seen := make(map[string]struct{}, len(rrset.Records))
	for i, record := range rrset.Records {
		if record == nil {
			return nil, fmt.Errorf("RRset record at index %d is nil", i)
		}
		header := record.Header()
		if header == nil {
			return nil, fmt.Errorf("RRset record at index %d has no DNS header", i)
		}
		if !strings.EqualFold(dns.Fqdn(header.Name), owner) ||
			header.Class != rrset.Class || header.Rrtype != rrset.Type {
			return nil, fmt.Errorf("RRset record at index %d does not match RRset owner, class, and type", i)
		}
		key := canonicalRRKey(record)
		if _, ok := seen[key]; ok {
			return nil, fmt.Errorf("RRset contains duplicate record at index %d", i)
		}
		seen[key] = struct{}{}
	}

	if len(signatures) == 0 {
		return nil, ErrNoSignatures
	}

	matchedKey := false
	validTime := false
	var lastErr error

	for i, signature := range signatures {
		if signature == nil {
			lastErr = fmt.Errorf("RRSIG at index %d is nil", i)
			continue
		}
		if !strings.EqualFold(dns.Fqdn(signature.Hdr.Name), owner) ||
			signature.Hdr.Class != rrset.Class ||
			signature.TypeCovered != rrset.Type {
			lastErr = fmt.Errorf("RRSIG at index %d does not cover the supplied RRset", i)
			continue
		}
		// Enforce signer-name containment: the RRSIG signer name must be the zone
		// containing the RRset owner (RFC 4035 section 5.3.1).
		signerName := dns.Fqdn(signature.SignerName)
		if !dns.IsSubDomain(signerName, owner) {
			lastErr = fmt.Errorf("RRSIG signer name %q does not contain RRset owner %q", signature.SignerName, owner)
			continue
		}
		if !signature.ValidityPeriod(at) {
			continue
		}
		validTime = true

		for _, key := range keys {
			if key == nil || key.Protocol != 3 {
				continue
			}
			if signature.KeyTag != key.KeyTag() ||
				signature.Algorithm != key.Algorithm ||
				!strings.EqualFold(signerName, dns.Fqdn(key.Hdr.Name)) {
				continue
			}
			matchedKey = true
			if err := signature.Verify(key, rrset.Records); err == nil {
				return signature, nil
			} else {
				lastErr = err
			}
		}
	}

	if !validTime {
		return nil, ErrSignatureNotValidAtTime
	}
	if !matchedKey {
		return nil, ErrNoMatchingKey
	}
	if lastErr != nil {
		return nil, fmt.Errorf("%w: %v", ErrNoValidSignature, lastErr)
	}
	return nil, ErrNoValidSignature
}
