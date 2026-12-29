/*
Copyright 2026 Red Hat, Inc.

Licensed under the Apache License, Version 2.0 (the "License");
you may not use this file except in compliance with the License.
You may obtain a copy of the License at

    http://www.apache.org/licenses/LICENSE-2.0

Unless required by applicable law or agreed to in writing, software
distributed under the License is distributed on an "AS IS" BASIS,
WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
See the License for the specific language governing permissions and
limitations under the License.
*/

// Package tls provides utilities for working with OpenShift TLS profiles.
package tls

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"

	configv1 "github.com/openshift/api/config/v1"
	libgocrypto "github.com/openshift/library-go/pkg/crypto"
	"k8s.io/klog/v2"
	"sigs.k8s.io/controller-runtime/pkg/client"
)

const (
	// APIServerName is the name of the APIServer resource in the cluster.
	APIServerName = "cluster"
)

var (
	// ErrCustomProfileNil is returned when a custom TLS profile is specified but the Custom field is nil.
	ErrCustomProfileNil = errors.New("custom TLS profile specified but Custom field is nil")

	// DefaultTLSCiphers are the default TLS ciphers for API servers.
	DefaultTLSCiphers = configv1.TLSProfiles[configv1.TLSProfileIntermediateType].Ciphers //nolint:gochecknoglobals
	// DefaultMinTLSVersion is the default minimum TLS version for API servers.
	DefaultMinTLSVersion = configv1.TLSProfiles[configv1.TLSProfileIntermediateType].MinTLSVersion //nolint:gochecknoglobals

	// HTTP2NextProtos are the ALPN protocols advertised when HTTP/2 is enabled,
	// with HTTP/1.1 fallback.
	HTTP2NextProtos = []string{"h2", "http/1.1"} //nolint:gochecknoglobals

	// HTTP1NextProtos are the ALPN protocols advertised when HTTP/2 is disabled,
	// restricting negotiation to HTTP/1.1 only. This provides defense-in-depth
	// against HTTP/2 Rapid Reset (CVE-2023-44487, CVE-2023-39325) alongside
	// the primary fixes in Go 1.21.3+ and golang.org/x/net v0.17.0+.
	HTTP1NextProtos = []string{"http/1.1"} //nolint:gochecknoglobals
)

// FetchAPIServerTLSProfile fetches the TLS profile spec configured in APIServer.
// If no profile is configured, the default profile is returned.
func FetchAPIServerTLSProfile(ctx context.Context, k8sClient client.Client) (configv1.TLSProfileSpec, error) {
	apiServer := &configv1.APIServer{}
	key := client.ObjectKey{Name: APIServerName}

	if err := k8sClient.Get(ctx, key, apiServer); err != nil {
		return configv1.TLSProfileSpec{}, fmt.Errorf("failed to get APIServer %q: %w", key.String(), err)
	}

	profile, err := GetTLSProfileSpec(apiServer.Spec.TLSSecurityProfile)
	if err != nil {
		return configv1.TLSProfileSpec{}, fmt.Errorf("failed to get TLS profile from APIServer %q: %w", key.String(), err)
	}

	return profile, nil
}

// FetchAPIServerTLSAdherencePolicy fetches the TLS adherence policy configured in APIServer.
// If no policy is configured, the default policy is returned.
func FetchAPIServerTLSAdherencePolicy(ctx context.Context, k8sClient client.Client) (configv1.TLSAdherencePolicy, error) {
	apiServer := &configv1.APIServer{}
	key := client.ObjectKey{Name: APIServerName}

	if err := k8sClient.Get(ctx, key, apiServer); err != nil {
		return configv1.TLSAdherencePolicyNoOpinion, fmt.Errorf("failed to get APIServer %q: %w", key.String(), err)
	}

	return apiServer.Spec.TLSAdherence, nil
}

// GetTLSProfileSpec returns TLSProfileSpec for the given profile.
// If no profile is configured, the default profile is returned.
func GetTLSProfileSpec(profile *configv1.TLSSecurityProfile) (configv1.TLSProfileSpec, error) {
	// Define the default profile (at the time of writing, this is the intermediate profile).
	defaultProfile := *configv1.TLSProfiles[configv1.TLSProfileIntermediateType]
	// If the profile is nil or the type is empty, return the default profile.
	if profile == nil || profile.Type == "" {
		return defaultProfile, nil
	}

	// Get the profile type.
	profileType := profile.Type

	// If the profile type is not custom, return the profile from the map.
	if profileType != configv1.TLSProfileCustomType {
		if tlsConfig, ok := configv1.TLSProfiles[profileType]; ok {
			return *tlsConfig, nil
		}

		// If the profile type is not found, return the default profile.
		return defaultProfile, nil
	}

	if profile.Custom == nil {
		// If the custom profile is nil, return an error.
		return configv1.TLSProfileSpec{}, ErrCustomProfileNil
	}

	// Return the custom profile spec.
	return profile.Custom.TLSProfileSpec, nil
}

// NewTLSConfigFromProfile returns a function that configures a tls.Config based on the provided TLSProfileSpec,
// along with any cipher names from the profile that are not supported by the library-go crypto package.
// It returns an error when the minimum TLS version is invalid.
// The returned function is intended to be used with controller-runtime's TLSOpts.
//
// Note: CipherSuites are only set when MinVersion is below TLS 1.3, as Go's TLS 1.3 implementation
// does not allow configuring cipher suites - all TLS 1.3 ciphers are always enabled.
// See: https://github.com/golang/go/issues/29349
//
// When the Go runtime is in FIPS mode, TLS groups that are not FIPS-approved are
// excluded from the curve preferences (see library-go's pkg/crypto FIPS helpers).
// Groups excluded by FIPS policy are not reported as unsupported; only
// unrecognized group names are.
func NewTLSConfigFromProfile(profile configv1.TLSProfileSpec) (tlsConfig func(*tls.Config), unsupported []string, err error) {
	minVersion, err := libgocrypto.TLSVersion(string(profile.MinTLSVersion))
	if err != nil {
		return nil, nil, fmt.Errorf("invalid minimum TLS version %q: %w", profile.MinTLSVersion, err)
	}
	cipherSuites, unsupportedCiphers := cipherCodes(profile.Ciphers)
	curvePrefs, unsupportedGroups := libgocrypto.TLSGroupsToCurveIDs(profile.Groups)

	// When the Go runtime is in FIPS mode, groups that are not FIPS-approved
	// (e.g. X25519 and the ML-KEM hybrids) are excluded before conversion so
	// that FIPS-enforcing TLS backends do not receive curve preferences they
	// would reject. Unsupported groups are computed from the original profile
	// groups above so that groups dropped by the FIPS allowlist are not
	// misreported as unsupported.
	fipsEnabled := libgocrypto.IsFIPSEnabled()
	if fipsEnabled {
		approvedGroups := libgocrypto.FIPSApprovedTLSGroups(profile.Groups)
		if dropped := fipsDroppedGroups(profile.Groups, approvedGroups); len(dropped) > 0 {
			klog.V(4).Infof("FIPS mode enabled: excluding non-approved TLS groups %q from curve preferences", dropped)
		}
		curvePrefs, _ = libgocrypto.TLSGroupsToCurveIDs(approvedGroups)
	}

	unsupported = unsupportedCiphers
	for _, g := range unsupportedGroups {
		unsupported = append(unsupported, string(g))
	}

	// A nonempty group list that yields no curve preferences after FIPS
	// filtering must not leave previously configured curve preferences in
	// place, as they may contain non-approved curves.
	clearCurvePreferences := fipsEnabled && len(profile.Groups) > 0 && len(curvePrefs) == 0

	return func(tlsConf *tls.Config) {
		tlsConf.MinVersion = minVersion
		if len(curvePrefs) > 0 || clearCurvePreferences {
			tlsConf.CurvePreferences = curvePrefs
		}

		// TLS 1.3 cipher suites are not configurable in Go (https://github.com/golang/go/issues/29349), so only set CipherSuites accordingly.
		// TODO: revisit this once we get an answer on the best way to handle this here:
		// https://docs.google.com/document/d/1cMc9E8psHfnoK06ntR8kHSWB8d3rMtmldhnmM4nImjs/edit?disco=AAABu_nPcYg
		if minVersion != tls.VersionTLS13 {
			tlsConf.CipherSuites = cipherSuites
		}
	}, unsupported, nil
}

// SetNextProtos returns a TLS configuration function that sets the ALPN
// protocol negotiation list on a tls.Config. Empty strings are silently
// ignored, which allows conditional protocol inclusion.
// The returned function is intended to be used with controller-runtime's TLSOpts.
//
// Example:
//
//	// Disable HTTP/2:
//	openshifttls.SetNextProtos("http/1.1")
//
//	// Enable HTTP/2 with fallback:
//	openshifttls.SetNextProtos("h2", "http/1.1")
//
//	// Using the well-known protocol lists:
//	openshifttls.SetNextProtos(openshifttls.HTTP1NextProtos...)
//	openshifttls.SetNextProtos(openshifttls.HTTP2NextProtos...)
func SetNextProtos(protos ...string) func(*tls.Config) {
	var p []string
	for _, proto := range protos {
		if proto != "" {
			p = append(p, proto)
		}
	}
	return func(c *tls.Config) {
		c.NextProtos = p
	}
}

// fipsDroppedGroups returns the groups present in groups but absent from
// approved, preserving order. It is used to log which profile groups were
// excluded by the FIPS allowlist.
func fipsDroppedGroups(groups, approved []configv1.TLSGroup) []configv1.TLSGroup {
	approvedSet := make(map[configv1.TLSGroup]struct{}, len(approved))
	for _, g := range approved {
		approvedSet[g] = struct{}{}
	}

	var dropped []configv1.TLSGroup
	for _, g := range groups {
		if _, ok := approvedSet[g]; !ok {
			dropped = append(dropped, g)
		}
	}
	return dropped
}

// cipherCode returns the TLS cipher code for an OpenSSL or IANA cipher name.
// Returns 0 if the cipher is not supported.
func cipherCode(cipher string) uint16 {
	// First try as IANA name directly.
	if code, err := libgocrypto.CipherSuite(cipher); err == nil {
		return code
	}

	// Try converting from OpenSSL name to IANA name.
	ianaCiphers := libgocrypto.OpenSSLToIANACipherSuites([]string{cipher})
	if len(ianaCiphers) == 1 {
		if code, err := libgocrypto.CipherSuite(ianaCiphers[0]); err == nil {
			return code
		}
	}

	// Return 0 if the cipher is not supported.
	return 0
}

// cipherCodes converts a list of cipher names (OpenSSL or IANA format) to their uint16 codes.
// Returns the converted codes and a list of any unsupported cipher names.
func cipherCodes(ciphers []string) (codes []uint16, unsupportedCiphers []string) {
	for _, cipher := range ciphers {
		code := cipherCode(cipher)
		if code == 0 {
			unsupportedCiphers = append(unsupportedCiphers, cipher)
			continue
		}

		codes = append(codes, code)
	}

	return codes, unsupportedCiphers
}
