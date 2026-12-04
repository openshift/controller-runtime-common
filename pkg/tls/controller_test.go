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
	"context"
	"sync"
	"sync/atomic"

	. "github.com/onsi/ginkgo/v2"
	. "github.com/onsi/gomega"
	configv1 "github.com/openshift/api/config/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	ctrl "sigs.k8s.io/controller-runtime"
	"sigs.k8s.io/controller-runtime/pkg/manager"
)

// atomicSlice provides thread-safe slice operations.
type atomicSlice[T any] struct {
	mu    sync.RWMutex
	items []T
}

func (s *atomicSlice[T]) Append(item T) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.items = append(s.items, item)
}

func (s *atomicSlice[T]) Index(i int) T {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.items[i]
}

func (s *atomicSlice[T]) Len() int {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return len(s.items)
}

var _ = Describe("SecurityProfileWatcher controller", func() {
	type profileChange struct {
		old configv1.TLSProfileSpec
		new configv1.TLSProfileSpec
	}

	type adherencePolicyChange struct {
		old configv1.TLSAdherencePolicy
		new configv1.TLSAdherencePolicy
	}

	var (
		mgrCancel              context.CancelFunc
		mgrDone                chan struct{}
		mgr                    manager.Manager
		apiServer              *configv1.APIServer
		profileChanges         *atomicSlice[profileChange]
		adherencePolicyChanges *atomicSlice[adherencePolicyChange]
		// profileChangeHook, when set, runs at the start of the OnProfileChange callback.
		profileChangeHook func()
	)

	BeforeEach(func() {
		var err error

		// Create the APIServer object.
		apiServer = &configv1.APIServer{
			ObjectMeta: metav1.ObjectMeta{
				Name: APIServerName,
			},
			Spec: configv1.APIServerSpec{
				TLSSecurityProfile: &configv1.TLSSecurityProfile{
					Type: configv1.TLSProfileIntermediateType,
				},
			},
		}
		Expect(k8sClient.Create(ctx, apiServer)).To(Succeed())

		// Create a new manager for each test.
		mgr, err = ctrl.NewManager(cfg, managerOptions)
		Expect(err).NotTo(HaveOccurred())

		// Reset callback tracking.
		profileChanges = &atomicSlice[profileChange]{}
		adherencePolicyChanges = &atomicSlice[adherencePolicyChange]{}
		profileChangeHook = nil
	})

	AfterEach(func() {
		// Stop the manager if it's running.
		if mgrCancel != nil {
			mgrCancel()
			<-mgrDone
		}

		// Clean up the APIServer object.
		Expect(k8sClient.Delete(ctx, apiServer)).To(Succeed())
	})

	startManager := func(initialProfile configv1.TLSProfileSpec, initialAdherencePolicy configv1.TLSAdherencePolicy) {
		var mgrCtx context.Context
		mgrCtx, mgrCancel = context.WithCancel(ctx)
		mgrDone = make(chan struct{})

		// Set up the TLS security profile watcher controller.
		watcher := &SecurityProfileWatcher{
			InitialTLSProfileSpec:     initialProfile,
			InitialTLSAdherencePolicy: initialAdherencePolicy,
			OnProfileChange: func(_ context.Context, oldSpec, newSpec configv1.TLSProfileSpec) {
				if profileChangeHook != nil {
					profileChangeHook()
				}

				profileChanges.Append(profileChange{old: oldSpec, new: newSpec})
			},
			OnAdherencePolicyChange: func(_ context.Context, oldPolicy, newPolicy configv1.TLSAdherencePolicy) {
				adherencePolicyChanges.Append(adherencePolicyChange{old: oldPolicy, new: newPolicy})
			},
		}
		Expect(watcher.SetupWithManager(mgr)).To(Succeed())

		// Start the manager in a goroutine.
		go func() {
			defer GinkgoRecover()
			defer close(mgrDone)
			err := mgr.Start(mgrCtx)
			Expect(err).NotTo(HaveOccurred())
		}()

		// Wait for the manager to be ready.
		Eventually(func() bool {
			return mgr.GetCache().WaitForCacheSync(mgrCtx)
		}).Should(BeTrue())
	}

	Context("when the TLS profile does not change", func() {
		It("should not invoke the callback", func() {
			// Start with the intermediate profile (same as what's configured).
			initialProfile, err := GetTLSProfileSpec(apiServer.Spec.TLSSecurityProfile)
			Expect(err).NotTo(HaveOccurred())
			startManager(initialProfile, apiServer.Spec.TLSAdherence)

			// Wait a bit and verify callback was not invoked.
			Consistently(profileChanges.Len).Should(Equal(0), "callback should not be invoked")
		})

		It("should not invoke the callback when switching to custom profile with identical settings", func() {
			// Start with the intermediate profile.
			initialProfile, err := GetTLSProfileSpec(apiServer.Spec.TLSSecurityProfile)
			Expect(err).NotTo(HaveOccurred())
			startManager(initialProfile, apiServer.Spec.TLSAdherence)

			// Get the intermediate profile spec to replicate it exactly.
			intermediateSpec := *configv1.TLSProfiles[configv1.TLSProfileIntermediateType]

			// Update the APIServer to use a custom profile with identical settings.
			apiServer.Spec.TLSSecurityProfile = &configv1.TLSSecurityProfile{
				Type: configv1.TLSProfileCustomType,
				Custom: &configv1.CustomTLSProfile{
					TLSProfileSpec: intermediateSpec,
				},
			}
			Expect(k8sClient.Update(ctx, apiServer)).To(Succeed())

			// Verify callback was NOT invoked since settings are identical.
			Consistently(profileChanges.Len).Should(Equal(0), "callback should not be invoked for identical settings")
		})

		It("should not invoke the callback when switching from custom profile to predefined profile with identical settings", func() {
			// Get the intermediate profile spec to replicate it exactly.
			intermediateSpec := *configv1.TLSProfiles[configv1.TLSProfileIntermediateType]

			// Update the APIServer to use a custom profile with identical settings to intermediate.
			apiServer.Spec.TLSSecurityProfile = &configv1.TLSSecurityProfile{
				Type: configv1.TLSProfileCustomType,
				Custom: &configv1.CustomTLSProfile{
					TLSProfileSpec: intermediateSpec,
				},
			}
			Expect(k8sClient.Update(ctx, apiServer)).To(Succeed())

			// Start with the custom profile.
			initialProfile, err := GetTLSProfileSpec(apiServer.Spec.TLSSecurityProfile)
			Expect(err).NotTo(HaveOccurred())
			startManager(initialProfile, apiServer.Spec.TLSAdherence)

			// Switch to the intermediate profile (which has identical settings).
			apiServer.Spec.TLSSecurityProfile = &configv1.TLSSecurityProfile{
				Type: configv1.TLSProfileIntermediateType,
			}
			Expect(k8sClient.Update(ctx, apiServer)).To(Succeed())

			// Verify callback was NOT invoked since settings are identical.
			Consistently(profileChanges.Len).Should(Equal(0), "callback should not be invoked for identical settings")
		})
	})

	Context("when the TLS profile changes", func() {
		It("should invoke the callback when MinTLSVersion changes", func() {
			// Start with the intermediate profile.
			initialProfile, err := GetTLSProfileSpec(apiServer.Spec.TLSSecurityProfile)
			Expect(err).NotTo(HaveOccurred())
			startManager(initialProfile, apiServer.Spec.TLSAdherence)

			// Update the APIServer to use the Modern profile (which has TLS 1.3).
			apiServer.Spec.TLSSecurityProfile = &configv1.TLSSecurityProfile{
				Type: configv1.TLSProfileModernType,
			}
			Expect(k8sClient.Update(ctx, apiServer)).To(Succeed())

			// Verify callback was invoked.
			Eventually(profileChanges.Len).Should(Equal(1), "callback should be invoked once")

			// Verify the callback received the correct profiles.
			change := profileChanges.Index(0)
			Expect(change.old).To(Equal(initialProfile), "callback should receive the initial profile as old")
			modernProfile, err := GetTLSProfileSpec(apiServer.Spec.TLSSecurityProfile)
			Expect(err).NotTo(HaveOccurred())
			Expect(change.new).To(Equal(modernProfile), "callback should receive the current profile as new")
		})

		It("should invoke the callback when switching to custom profile with different TLS settings", func() {
			// Start with the intermediate profile.
			initialProfile, err := GetTLSProfileSpec(apiServer.Spec.TLSSecurityProfile)
			Expect(err).NotTo(HaveOccurred())
			startManager(initialProfile, apiServer.Spec.TLSAdherence)

			// Define the custom profile we'll switch to.
			customSpec := configv1.TLSProfileSpec{
				Ciphers:       []string{"TLS_AES_128_GCM_SHA256", "TLS_AES_256_GCM_SHA384"},
				MinTLSVersion: configv1.VersionTLS13,
			}

			// Update the APIServer to use a custom profile.
			apiServer.Spec.TLSSecurityProfile = &configv1.TLSSecurityProfile{
				Type: configv1.TLSProfileCustomType,
				Custom: &configv1.CustomTLSProfile{
					TLSProfileSpec: customSpec,
				},
			}
			Expect(k8sClient.Update(ctx, apiServer)).To(Succeed())

			// Verify callback was invoked.
			Eventually(profileChanges.Len).Should(Equal(1), "callback should be invoked once")

			// Verify the callback received the correct profiles.
			change := profileChanges.Index(0)
			Expect(change.old).To(Equal(initialProfile), "callback should receive the initial profile as old")
			Expect(change.new).To(Equal(customSpec), "callback should receive the custom profile as new")
		})

		It("should invoke the callback when switching from custom to predefined profile with different TLS settings", func() {
			// Update the APIServer to use a custom profile first.
			apiServer.Spec.TLSSecurityProfile = &configv1.TLSSecurityProfile{
				Type: configv1.TLSProfileCustomType,
				Custom: &configv1.CustomTLSProfile{
					TLSProfileSpec: configv1.TLSProfileSpec{
						Ciphers:       []string{"TLS_AES_128_GCM_SHA256"},
						MinTLSVersion: configv1.VersionTLS13,
					},
				},
			}
			Expect(k8sClient.Update(ctx, apiServer)).To(Succeed())

			// Start with the custom profile.
			initialProfile, err := GetTLSProfileSpec(apiServer.Spec.TLSSecurityProfile)
			Expect(err).NotTo(HaveOccurred())
			startManager(initialProfile, apiServer.Spec.TLSAdherence)

			// Switch back to the intermediate profile.
			apiServer.Spec.TLSSecurityProfile = &configv1.TLSSecurityProfile{
				Type: configv1.TLSProfileIntermediateType,
			}
			Expect(k8sClient.Update(ctx, apiServer)).To(Succeed())

			// Verify callback was invoked.
			Eventually(profileChanges.Len).Should(Equal(1), "callback should be invoked once")
		})

		It("should invoke the callback twice when profile changes from A to B and back to A", func() {
			// Start with the intermediate profile (profile A).
			initialProfile, err := GetTLSProfileSpec(apiServer.Spec.TLSSecurityProfile)
			Expect(err).NotTo(HaveOccurred())
			startManager(initialProfile, apiServer.Spec.TLSAdherence)

			// Change from A (Intermediate) to B (Modern).
			apiServer.Spec.TLSSecurityProfile = &configv1.TLSSecurityProfile{
				Type: configv1.TLSProfileModernType,
			}
			Expect(k8sClient.Update(ctx, apiServer)).To(Succeed())

			// Wait for the first callback.
			Eventually(profileChanges.Len).Should(Equal(1), "callback should be invoked once after A -> B")

			// Change from B (Modern) back to A (Intermediate).
			apiServer.Spec.TLSSecurityProfile = &configv1.TLSSecurityProfile{
				Type: configv1.TLSProfileIntermediateType,
			}
			Expect(k8sClient.Update(ctx, apiServer)).To(Succeed())

			// Wait for the second callback.
			Eventually(profileChanges.Len).Should(Equal(2), "callback should be invoked twice after A -> B -> A")

			// Verify the captured changes are correct.
			intermediateProfile, err := GetTLSProfileSpec(&configv1.TLSSecurityProfile{Type: configv1.TLSProfileIntermediateType})
			Expect(err).NotTo(HaveOccurred())
			modernProfile, err := GetTLSProfileSpec(&configv1.TLSSecurityProfile{Type: configv1.TLSProfileModernType})
			Expect(err).NotTo(HaveOccurred())

			// First change: Intermediate -> Modern.
			firstChange := profileChanges.Index(0)
			Expect(firstChange.old).To(Equal(intermediateProfile), "first change should have Intermediate as old")
			Expect(firstChange.new).To(Equal(modernProfile), "first change should have Modern as new")

			// Second change: Modern -> Intermediate.
			secondChange := profileChanges.Index(1)
			Expect(secondChange.old).To(Equal(modernProfile), "second change should have Modern as old")
			Expect(secondChange.new).To(Equal(intermediateProfile), "second change should have Intermediate as new")
		})
	})

	Context("when the profile is nil initially", func() {
		It("should use the default profile and invoke the callback when changes are detected", func() {
			// Update APIServer to have nil profile.
			apiServer.Spec.TLSSecurityProfile = nil
			Expect(k8sClient.Update(ctx, apiServer)).To(Succeed())

			// Start with the default (nil -> intermediate) profile.
			initialProfile, err := GetTLSProfileSpec(nil)
			Expect(err).NotTo(HaveOccurred())
			startManager(initialProfile, apiServer.Spec.TLSAdherence)

			// Update the APIServer to use the Modern profile.
			apiServer.Spec.TLSSecurityProfile = &configv1.TLSSecurityProfile{
				Type: configv1.TLSProfileModernType,
			}
			Expect(k8sClient.Update(ctx, apiServer)).To(Succeed())

			// Verify callback was invoked.
			Eventually(profileChanges.Len).Should(Equal(1), "callback should be invoked once")
		})
	})

	Context("when the TLS adherence policy changes", func() {
		It("should invoke the callback when policy changes", func() {
			// Start with the intermediate profile.
			initialProfile, err := GetTLSProfileSpec(apiServer.Spec.TLSSecurityProfile)
			Expect(err).NotTo(HaveOccurred())
			startManager(initialProfile, apiServer.Spec.TLSAdherence)

			// Update the APIServer to use a different adherence policy.
			apiServer.Spec.TLSAdherence = configv1.TLSAdherencePolicyStrictAllComponents
			Expect(k8sClient.Update(ctx, apiServer)).To(Succeed())

			// Verify callback was invoked.
			Eventually(adherencePolicyChanges.Len).Should(Equal(1), "callback should be invoked once")

			// Verify the callback received the correct policies.
			change := adherencePolicyChanges.Index(0)
			Expect(change.old).To(Equal(configv1.TLSAdherencePolicyNoOpinion), "callback should receive the initial policy as old")
			Expect(change.new).To(Equal(configv1.TLSAdherencePolicyStrictAllComponents), "callback should receive the current policy as new")
		})
	})

	Context("when the TLS profile changed before the watcher started", func() {
		It("should invoke the callback without any further update", func() {
			// The operator was configured with the Modern profile,
			// but the APIServer already uses the Intermediate one.
			initialProfile, err := GetTLSProfileSpec(&configv1.TLSSecurityProfile{Type: configv1.TLSProfileModernType})
			Expect(err).NotTo(HaveOccurred())
			startManager(initialProfile, apiServer.Spec.TLSAdherence)

			// Verify callback was invoked.
			Eventually(profileChanges.Len).Should(Equal(1), "callback should be invoked once")

			// Verify the callback received the correct profiles.
			change := profileChanges.Index(0)
			Expect(change.old).To(Equal(initialProfile), "callback should receive the initial profile as old")
			currentProfile, err := GetTLSProfileSpec(apiServer.Spec.TLSSecurityProfile)
			Expect(err).NotTo(HaveOccurred())
			Expect(change.new).To(Equal(currentProfile), "callback should receive the current profile as new")
		})
	})

	Context("when another APIServer object changes", func() {
		It("should not invoke the callback", func() {
			// Start with the intermediate profile.
			initialProfile, err := GetTLSProfileSpec(apiServer.Spec.TLSSecurityProfile)
			Expect(err).NotTo(HaveOccurred())
			startManager(initialProfile, apiServer.Spec.TLSAdherence)

			// Create another APIServer object with a different profile.
			otherAPIServer := &configv1.APIServer{
				ObjectMeta: metav1.ObjectMeta{
					Name: "not-" + APIServerName,
				},
				Spec: configv1.APIServerSpec{
					TLSSecurityProfile: &configv1.TLSSecurityProfile{
						Type: configv1.TLSProfileModernType,
					},
				},
			}
			Expect(k8sClient.Create(ctx, otherAPIServer)).To(Succeed())
			DeferCleanup(func() {
				Expect(k8sClient.Delete(ctx, otherAPIServer)).To(Succeed())
			})

			// Update it as well, to cover both the add and the update events.
			otherAPIServer.Spec.TLSSecurityProfile = &configv1.TLSSecurityProfile{
				Type: configv1.TLSProfileOldType,
			}
			Expect(k8sClient.Update(ctx, otherAPIServer)).To(Succeed())

			// Verify callback was NOT invoked.
			Consistently(profileChanges.Len).Should(Equal(0), "callback should not be invoked for another APIServer object")
		})
	})

	Context("when a callback panics", func() {
		It("should recover, keep running and report the change again on the next event", func() {
			// Panic on the first invocation of the callback only.
			var calls atomic.Int32
			profileChangeHook = func() {
				if calls.Add(1) == 1 {
					panic("callback failure")
				}
			}

			// Start with the intermediate profile.
			initialProfile, err := GetTLSProfileSpec(apiServer.Spec.TLSSecurityProfile)
			Expect(err).NotTo(HaveOccurred())
			startManager(initialProfile, apiServer.Spec.TLSAdherence)

			// Update the APIServer to use the Modern profile, the callback panics.
			apiServer.Spec.TLSSecurityProfile = &configv1.TLSSecurityProfile{
				Type: configv1.TLSProfileModernType,
			}
			Expect(k8sClient.Update(ctx, apiServer)).To(Succeed())

			Eventually(calls.Load).Should(Equal(int32(1)), "callback should be invoked and panic")
			Consistently(mgrDone).ShouldNot(BeClosed(), "manager should keep running after the panic")
			Expect(profileChanges.Len()).To(Equal(0), "panicking invocation should not record a change")

			// Update the APIServer to use the Old profile.
			apiServer.Spec.TLSSecurityProfile = &configv1.TLSSecurityProfile{
				Type: configv1.TLSProfileOldType,
			}
			Expect(k8sClient.Update(ctx, apiServer)).To(Succeed())

			// Verify the callback was invoked again.
			Eventually(profileChanges.Len).Should(Equal(1), "callback should be invoked after the panic")

			// The profile is not persisted when the callback panics,
			// so the change is still reported against the initial profile.
			change := profileChanges.Index(0)
			Expect(change.old).To(Equal(initialProfile), "callback should receive the initial profile as old")
			oldProfile, err := GetTLSProfileSpec(apiServer.Spec.TLSSecurityProfile)
			Expect(err).NotTo(HaveOccurred())
			Expect(change.new).To(Equal(oldProfile), "callback should receive the current profile as new")
		})
	})
})

var _ = Describe("SecurityProfileWatcher event handling", func() {
	It("should ignore an invalid TLS profile and handle the following valid one", func() {
		initialProfile, err := GetTLSProfileSpec(nil)
		Expect(err).NotTo(HaveOccurred())

		var changes []configv1.TLSProfileSpec

		watcher := &SecurityProfileWatcher{
			InitialTLSProfileSpec: initialProfile,
			OnProfileChange: func(_ context.Context, _, newSpec configv1.TLSProfileSpec) {
				changes = append(changes, newSpec)
			},
		}

		apiServer := &configv1.APIServer{
			ObjectMeta: metav1.ObjectMeta{Name: APIServerName},
			Spec: configv1.APIServerSpec{
				// A custom profile without the custom spec is invalid.
				TLSSecurityProfile: &configv1.TLSSecurityProfile{Type: configv1.TLSProfileCustomType},
			},
		}
		watcher.handle(ctx, apiServer)
		Expect(changes).To(BeEmpty(), "callback should not be invoked for an invalid profile")
		Expect(watcher.InitialTLSProfileSpec).To(Equal(initialProfile), "invalid profile should not be persisted")

		apiServer.Spec.TLSSecurityProfile = &configv1.TLSSecurityProfile{Type: configv1.TLSProfileModernType}
		watcher.handle(ctx, apiServer)

		modernProfile, err := GetTLSProfileSpec(apiServer.Spec.TLSSecurityProfile)
		Expect(err).NotTo(HaveOccurred())
		Expect(changes).To(ConsistOf(modernProfile), "callback should be invoked for the valid profile")
	})
})
