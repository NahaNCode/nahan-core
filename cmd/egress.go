package cmd

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/NahaNCode/nahan-core/app/xdispatcher"
	"github.com/NahaNCode/nahan-core/manager"
	"github.com/NahaNCode/nahan-core/utility/controlplane"
	"github.com/NahaNCode/nahan-core/utility/egress"
	"github.com/xtls/xray-core/features/routing"
	"os"
	"path/filepath"
	"time"
)

func restoreEgress(c *controlplane.Client, config *manager.Config) error {
	config.ResolveExternalOutbound = func(binding egress.ExternalBinding) (json.RawMessage, error) {
		return egress.ReadExternal(c.ExternalOutboundDirectory(), c.Config.CoreID, c.Key, binding)
	}
	config.ResolveEgressPrincipal = func(binding egress.PrincipalBinding) (egress.PrincipalCredential, error) {
		return egress.ReadPrincipal(c.ImportedCredentialDirectory(), c.Config.CoreID, c.Key, binding)
	}
	config.ResolveEgressCredential = func(binding egress.CredentialBinding) (egress.SSCredential, error) {
		return egress.ReadCredential(c.ImportedCredentialDirectory(), c.Config.CoreID, c.Key, binding)
	}
	state, err := egress.LoadState(filepath.Join(filepath.Dir(c.Config.KeyFile), "egress-state.bin"), c.Config.CoreID, c.Key)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	var plan manager.EgressPlan
	if err = json.Unmarshal(state.Plan, &plan); err != nil {
		return err
	}
	if _, _, err = egress.Canonical(plan.Snapshot); err != nil {
		return err
	}
	config.RestoredEgress = &plan
	config.EgressExpiresAt = state.ExpiresAt
	config.PersistentEgress = state.RoutePublication == "committed"
	if state.RoutePublication != "" && state.RoutePublication != "committed" {
		config.EgressExpiresAt = time.Unix(1, 0)
	}
	return nil
}

func managedEgressRenewalDue(config *manager.Config, now time.Time) bool {
	return config.RestoredEgress != nil && !config.EgressExpiresAt.After(now.Add(15*time.Second))
}

func renewManagedEgressBeforeControlWork(c *controlplane.Client, m *manager.Manager, config *manager.Config) error {
	if !managedEgressRenewalDue(config, time.Now()) {
		return nil
	}
	return syncEgress(c, m, config)
}

func syncEgress(c *controlplane.Client, m *manager.Manager, config *manager.Config) error {
	return syncEgressContext(context.Background(), c, m, config)
}

func syncEgressContext(ctx context.Context, c *controlplane.Client, m *manager.Manager, config *manager.Config) error {
	if c.RoutingPolicyRefresh != nil {
		c.RoutingPolicyRefresh()
	}
	if c.Config.HasCustomRouting {
		c.CloseEgressHealth()
		c.CloseEgressPreflight()
		return errors.New("routing policy requires approval")
	}
	observeInstalledEgress(c, m, config)
	state, err := c.Egress(ctx)
	if err != nil {
		return err
	}
	// A fresh, unchanged panel authorization can renew the live route using its
	// existing credentials, even if the separate credential delivery is delayed.
	liveRenewed := false
	if state.Desired != nil && config.RestoredEgress != nil {
		current, marshalErr := json.Marshal(config.RestoredEgress)
		var desired manager.EgressPlan
		if marshalErr == nil && json.Unmarshal([]byte(state.Desired.PlanJSON), &desired) == nil {
			candidate, candidateErr := json.Marshal(desired)
			if candidateErr == nil && string(current) == string(candidate) {
				if err = applyDesiredEgressContext(ctx, c, m, config, state.Desired); err != nil {
					return err
				}
				liveRenewed = true
			}
		}
	}
	if state.CredentialRuntimeVersion == 1 {
		if err = c.SyncEgressCredentials(ctx); err != nil {
			var unavailable *controlplane.CredentialDeliveryUnavailable
			if errors.As(err, &unavailable) {
				return err
			}
			// A delivery failure must finish this candidate, not leave the panel
			// waiting for a probe that never started. Do not report raw errors.
			if state.Prepared != nil {
				c.CloseEgressPreflight()
				if receiptErr := c.EgressReceipt(ctx, "prepared", *state.Prepared, egressDeliveryFailureCode(err)); receiptErr != nil {
					return errors.Join(err, receiptErr)
				}
			}
			return err
		}
	}
	// Renew/apply the live snapshot before starting any candidate path work.
	if !liveRenewed {
		if err = applyDesiredEgressContext(ctx, c, m, config, state.Desired); err != nil {
			return err
		}
	}
	observePublishedEgress(c, m, state.Desired)
	if state.Prepared != nil {
		var plan manager.EgressPlan
		code := ""
		if json.Unmarshal([]byte(state.Prepared.PlanJSON), &plan) != nil || m.CheckEgress(plan) != nil {
			code = "preflight_failed"
		}
		if code != "" {
			c.CloseEgressPreflight()
			return c.EgressReceipt(ctx, "prepared", *state.Prepared, code)
		}
		return c.PreparedReceipt(ctx, state.Prepared, func(ctx context.Context) error {
			for _, profile := range plan.Profiles {
				if profile.Principal != nil || profile.Secret != nil || profile.External != nil {
					if err := m.ProbeEgressProfile(ctx, profile, c.ProbeViaSOCKS); err != nil {
						return err
					}
				}
			}
			return nil
		})
	}
	return c.PreparedReceipt(ctx, nil, nil)
}

func egressDeliveryFailureCode(err error) string {
	switch err.Error() {
	case "egress recipient mismatch":
		return "credential_recipient_mismatch"
	case "egress credential authentication failed":
		return "credential_authentication_failed"
	case "egress import scope rejected", "expired egress credential scope":
		return "credential_scope_invalid"
	case "imported credential identity conflict", "principal import identity conflict":
		return "credential_identity_conflict"
	default:
		return "credential_import_failed"
	}
}

func observeInstalledEgress(c *controlplane.Client, m *manager.Manager, config *manager.Config) {
	if !config.PersistentEgress || config.RestoredEgress == nil {
		return
	}
	state, err := egress.LoadState(filepath.Join(filepath.Dir(c.Config.KeyFile), "egress-state.bin"), c.Config.CoreID, c.Key)
	if err != nil || state.RoutePublication != "committed" {
		return
	}
	var plan manager.EgressPlan
	if json.Unmarshal(state.Plan, &plan) != nil || plan.Snapshot.Revision != config.RestoredEgress.Snapshot.Revision {
		return
	}
	digest := sha256.Sum256(state.Plan)
	document := &controlplane.EgressDocument{Revision: plan.Snapshot.Revision, Digest: hex.EncodeToString(digest[:]), PlanJSON: string(state.Plan)}
	observePublishedEgress(c, m, document)
}

func observePublishedEgress(c *controlplane.Client, m *manager.Manager, document *controlplane.EgressDocument) {
	if document == nil {
		// Absence during synchronization is not withdrawal of the installed snapshot.
		return
	}
	var plan manager.EgressPlan
	if document.Validate() != nil || json.Unmarshal([]byte(document.PlanJSON), &plan) != nil {
		return
	}
	// Test only profiles actually bound to live entries, sharing one result per profile.
	bound := map[string]bool{}
	for _, b := range plan.Snapshot.Bindings {
		bound[b.Outbound] = true
	}
	c.ObserveEgress(document, func(ctx context.Context) []controlplane.EgressHealthResult {
		results := make([]controlplane.EgressHealthResult, 0)
		profiles := make([]manager.EgressProfile, 0)
		for _, profile := range plan.Profiles {
			if bound[profile.ID] && (profile.Principal != nil || profile.Secret != nil || profile.External != nil) {
				profiles = append(profiles, profile)
			}
		}
		for _, index := range c.EgressHealthBatch(len(profiles), 4) {
			profile := profiles[index]
			if ctx.Err() != nil {
				break
			}
			if !bound[profile.ID] || (profile.Principal == nil && profile.Secret == nil && profile.External == nil) {
				continue
			}
			var latency int64
			err := m.ProbeEgressProfile(ctx, profile, func(ctx context.Context, address, user, password string) error {
				start := time.Now()
				err := c.ProbeViaSOCKS(ctx, address, user, password)
				latency = time.Since(start).Milliseconds()
				return err
			})
			results = append(results, controlplane.EgressHealthResult{ProfileID: profile.ID, Alive: err == nil, LatencyMS: latency, CheckedAt: time.Now().UTC()})
		}
		return results
	})
}

func applyDesiredEgress(c *controlplane.Client, m *manager.Manager, config *manager.Config, desired *controlplane.EgressDocument) error {
	return applyDesiredEgressContext(context.Background(), c, m, config, desired)
}

func applyDesiredEgressContext(ctx context.Context, c *controlplane.Client, m *manager.Manager, config *manager.Config, desired *controlplane.EgressDocument) error {
	if desired == nil {
		return nil
	}
	document := *desired
	var plan manager.EgressPlan
	var err error
	if json.Unmarshal([]byte(document.PlanJSON), &plan) != nil {
		return c.EgressReceipt(ctx, "applied", document, "apply_failed")
	}
	if config.RestoredEgress != nil && plan.Snapshot.Revision < config.RestoredEgress.Snapshot.Revision {
		return c.EgressReceipt(ctx, "applied", document, "stale_plan")
	}
	if err = m.CheckEgress(plan); err != nil {
		return c.EgressReceipt(ctx, "applied", document, "apply_failed")
	}
	expires := time.Now().Add(time.Duration(plan.Snapshot.LeaseSeconds) * time.Second)
	path := filepath.Join(filepath.Dir(c.Config.KeyFile), "egress-state.bin")
	// Write-ahead persistence: crash recovery must never restore an unmanaged
	// direct path for an inbound whose managed route was already published.
	journal := egress.State{CoreID: c.Config.CoreID, ExpiresAt: expires, Plan: []byte(document.PlanJSON), RoutePublication: "prepared"}
	if err = egress.SaveState(path, c.Config.CoreID, c.Key, journal); err != nil {
		return c.EgressReceipt(ctx, "applied", document, "persistence_failed")
	}
	if err = m.ApplyEgress(plan); err != nil {
		// The journaled candidate is blocked, not active, after a failed apply.
		blocked := plan.Snapshot
		d := m.Server.GetFeature(routing.DispatcherType()).(*xdispatcher.DefaultDispatcher)
		_ = d.Egress.Replace(blocked, func(string) bool { return true })
		d.Egress.RestrictLease(time.Now().Add(-time.Second))
		config.PersistentEgress = false
		config.EgressExpiresAt = time.Unix(1, 0)
		return c.EgressReceipt(ctx, "applied", document, "apply_failed")
	}
	journal.RoutePublication = "committed"
	if err = egress.SaveState(path, c.Config.CoreID, c.Key, journal); err != nil {
		m.RestrictManagedEgress(time.Now().Add(-time.Second))
		config.PersistentEgress = false
		config.EgressExpiresAt = time.Unix(1, 0)
		return c.EgressReceipt(ctx, "applied", document, "persistence_failed")
	}
	config.RestoredEgress = &plan
	config.EgressExpiresAt = expires
	config.PersistentEgress = true
	return c.EgressReceipt(ctx, "applied", document, "")
}
