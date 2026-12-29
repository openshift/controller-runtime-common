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

package tls

import (
	"crypto/tls"
	"os"
	"os/exec"
	"strings"
	"testing"

	. "github.com/onsi/gomega"
	configv1 "github.com/openshift/api/config/v1"
	libgocrypto "github.com/openshift/library-go/pkg/crypto"
)

// fipsSubprocessEnv marks the re-executed test binary that runs with
// GODEBUG=fips140=on, so FIPS-only expectations can be exercised
// deterministically without depending on the host's FIPS configuration.
const fipsSubprocessEnv = "CRCTLS_FIPS_SUBPROCESS"

// TestNewTLSConfigFromProfileGroupFiltering verifies TLS group handling in
// both regular and FIPS mode. The regular run asserts expectations matching
// the current process's FIPS state, then re-executes itself in a subprocess
// with the Go FIPS 140 module force-enabled via GODEBUG=fips140=on.
func TestNewTLSConfigFromProfileGroupFiltering(t *testing.T) {
	if os.Getenv(fipsSubprocessEnv) == "1" {
		assertGroupFiltering(t, true)
		return
	}

	assertGroupFiltering(t, libgocrypto.IsFIPSEnabled())

	// Re-execute this test with the Go FIPS 140 module enabled. Any existing
	// GODEBUG setting is dropped so fips140=on is the only one in effect.
	var env []string
	for _, e := range os.Environ() {
		if !strings.HasPrefix(e, "GODEBUG=") {
			env = append(env, e)
		}
	}
	env = append(env, "GODEBUG=fips140=on", fipsSubprocessEnv+"=1")

	cmd := exec.Command(os.Args[0], "-test.run", "^TestNewTLSConfigFromProfileGroupFiltering$")
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("FIPS subprocess failed: %v\n%s", err, out)
	}
}

func assertGroupFiltering(t *testing.T, fipsEnabled bool) {
	t.Helper()
	g := NewWithT(t)
	g.Expect(libgocrypto.IsFIPSEnabled()).To(Equal(fipsEnabled))

	p256, p384, p521 := tls.CurveP256, tls.CurveP384, tls.CurveP521
	x25519, x25519mlkem := tls.X25519, tls.X25519MLKEM768

	// mixedCurves is the expected CurvePreferences for the mixed group list
	// below: in FIPS mode only the NIST P-curves survive, in profile order;
	// otherwise every recognized group is converted.
	mixedGroups := []configv1.TLSGroup{
		configv1.TLSGroupX25519MLKEM768,
		configv1.TLSGroupSecP384r1,
		configv1.TLSGroupX25519,
		configv1.TLSGroupSecP521r1,
		configv1.TLSGroupSecP256r1,
		configv1.TLSGroup("unknown_group"),
	}
	var mixedCurves []tls.CurveID
	if fipsEnabled {
		mixedCurves = []tls.CurveID{p384, p521, p256}
	} else {
		mixedCurves = []tls.CurveID{x25519mlkem, p384, x25519, p521, p256}
	}

	t.Run("mixed approved and non-approved groups", func(t *testing.T) {
		g := NewWithT(t)
		profile := configv1.TLSProfileSpec{
			MinTLSVersion: configv1.VersionTLS12,
			Groups:        mixedGroups,
		}

		tlsConfigFn, unsupported, err := NewTLSConfigFromProfile(profile)
		g.Expect(err).NotTo(HaveOccurred())

		// Only the genuinely unrecognized group is reported; groups dropped
		// by the FIPS allowlist are recognized and must not be reported.
		g.Expect(unsupported).To(ConsistOf("unknown_group"))

		tlsConf := &tls.Config{}
		tlsConfigFn(tlsConf)
		g.Expect(tlsConf.CurvePreferences).To(Equal(mixedCurves))
	})

	t.Run("only non-approved groups", func(t *testing.T) {
		g := NewWithT(t)
		profile := configv1.TLSProfileSpec{
			MinTLSVersion: configv1.VersionTLS13,
			Groups: []configv1.TLSGroup{
				configv1.TLSGroupX25519,
				configv1.TLSGroupX25519MLKEM768,
			},
		}

		tlsConfigFn, unsupported, err := NewTLSConfigFromProfile(profile)
		g.Expect(err).NotTo(HaveOccurred())
		g.Expect(unsupported).To(BeEmpty())

		if !fipsEnabled {
			// Non-FIPS: both groups are recognized and converted.
			tlsConf := &tls.Config{CurvePreferences: []tls.CurveID{p256}}
			tlsConfigFn(tlsConf)
			g.Expect(tlsConf.CurvePreferences).To(Equal([]tls.CurveID{x25519, x25519mlkem}))
			return
		}

		// FIPS: the nonempty group list filters down to nothing, so any
		// previously configured curve preferences must be cleared rather
		// than silently retained.
		tlsConf := &tls.Config{CurvePreferences: []tls.CurveID{x25519, p256}}
		tlsConfigFn(tlsConf)
		g.Expect(tlsConf.CurvePreferences).To(BeEmpty())
		g.Expect(tlsConf.MinVersion).To(Equal(uint16(tls.VersionTLS13)))
		// TLS 1.3 cipher suites remain unset.
		g.Expect(tlsConf.CipherSuites).To(BeNil())
	})

	t.Run("empty group list leaves curve preferences untouched", func(t *testing.T) {
		g := NewWithT(t)
		for _, groups := range [][]configv1.TLSGroup{nil, {}} {
			profile := configv1.TLSProfileSpec{
				MinTLSVersion: configv1.VersionTLS12,
				Groups:        groups,
			}

			tlsConfigFn, unsupported, err := NewTLSConfigFromProfile(profile)
			g.Expect(err).NotTo(HaveOccurred())
			g.Expect(unsupported).To(BeEmpty())

			tlsConf := &tls.Config{CurvePreferences: []tls.CurveID{x25519}}
			tlsConfigFn(tlsConf)
			g.Expect(tlsConf.CurvePreferences).To(Equal([]tls.CurveID{x25519}))
		}
	})

	t.Run("TLS versions and cipher suites are unaffected", func(t *testing.T) {
		g := NewWithT(t)

		profile12 := configv1.TLSProfileSpec{
			MinTLSVersion: configv1.VersionTLS12,
			Ciphers:       []string{"ECDHE-RSA-AES128-GCM-SHA256"},
			Groups:        mixedGroups,
		}
		tlsConfigFn, _, err := NewTLSConfigFromProfile(profile12)
		g.Expect(err).NotTo(HaveOccurred())
		tlsConf := &tls.Config{}
		tlsConfigFn(tlsConf)
		g.Expect(tlsConf.MinVersion).To(Equal(uint16(tls.VersionTLS12)))
		g.Expect(tlsConf.CipherSuites).To(Equal([]uint16{tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256}))
		g.Expect(tlsConf.CurvePreferences).To(Equal(mixedCurves))

		profile13 := configv1.TLSProfileSpec{
			MinTLSVersion: configv1.VersionTLS13,
			Groups:        mixedGroups,
		}
		tlsConfigFn, _, err = NewTLSConfigFromProfile(profile13)
		g.Expect(err).NotTo(HaveOccurred())
		tlsConf = &tls.Config{}
		tlsConfigFn(tlsConf)
		g.Expect(tlsConf.MinVersion).To(Equal(uint16(tls.VersionTLS13)))
		g.Expect(tlsConf.CipherSuites).To(BeNil())
		g.Expect(tlsConf.CurvePreferences).To(Equal(mixedCurves))
	})
}
