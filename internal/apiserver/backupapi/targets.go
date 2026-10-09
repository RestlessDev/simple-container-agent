// SPDX-License-Identifier: Apache-2.0

package backupapi

import (
	"net/http"

	"github.com/RestlessDev/simple-container-agent/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/internal/backup"
	"github.com/RestlessDev/simple-container-agent/internal/backup/archive"
	"github.com/RestlessDev/simple-container-agent/pkg/apitypes"
)

// putTargets handles PUT /v1/agent/backup-targets (guide §16.1): define
// named S3-compatible targets with at-rest sealed credentials.
func (h *handlers) putTargets(w http.ResponseWriter, r *http.Request) {
	var req apitypes.BackupTargetsRequest
	if !apiserver.DecodeJSON(w, r, &req) {
		return
	}
	if len(req.Targets) == 0 {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidBody,
			"targets must contain at least one entry"))
		return
	}
	for name, tg := range req.Targets {
		if err := validateTargetName(name); err != nil {
			apiserver.WriteError(w, r, err)
			return
		}
		if tg.Endpoint == "" || tg.Bucket == "" {
			apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidRequest,
				"each target needs endpoint and bucket").WithDetails("parameter", name))
			return
		}
	}
	for name, tg := range req.Targets {
		t, sealed := TargetFromWire(name, tg)
		if err := h.d.Targets.Put(r.Context(), name, t, sealed); err != nil {
			apiserver.WriteError(w, r, err)
			return
		}
	}
	apiserver.WriteJSON(w, http.StatusNoContent, nil)
}

// listTargets handles GET /v1/agent/backup-targets (guide §16.1).
func (h *handlers) listTargets(w http.ResponseWriter, r *http.Request) {
	all, err := h.d.Targets.All(r.Context())
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	out := apitypes.BackupTargetsRequest{Targets: map[string]apitypes.BackupTarget{}}
	for _, t := range all {
		ps := t.PathStyle
		out.Targets[t.Name] = apitypes.BackupTarget{
			Endpoint:  t.Endpoint,
			Region:    t.Region,
			Bucket:    t.Bucket,
			Prefix:    t.Prefix,
			PathStyle: &ps,
		}
	}
	apiserver.WriteJSON(w, http.StatusOK, out)
}

// TargetFromWire converts one wire target (PUT /agent/backup-targets or
// fleet config backup_targets) to the stored form plus its sealed
// credentials.
func TargetFromWire(name string, tg apitypes.BackupTarget) (backup.Target, apitypes.SealedValue) {
	t := backup.Target{
		Name:       name,
		Endpoint:   tg.Endpoint,
		Region:     tg.Region,
		Bucket:     tg.Bucket,
		Prefix:     tg.Prefix,
		PathStyle:  tg.PathStyle != nil && *tg.PathStyle,
		Recipients: toBackupRecipients(tg.Recipients),
	}
	var sealed apitypes.SealedValue
	if tg.SealedCredentials != nil {
		sealed = *tg.SealedCredentials
	}
	return t, sealed
}

func toBackupRecipients(rs []apitypes.Recipient) []archive.Recipient {
	out := make([]archive.Recipient, 0, len(rs))
	for _, rr := range rs {
		out = append(out, archive.Recipient{KeyID: rr.KID, Pub: decodeRecipientPub(rr.Pub)})
	}
	return out
}

func validateTargetName(name string) error {
	if name == "" {
		return apierr.NewCode(apierr.InvalidRequest, "target name is required").
			WithDetails("parameter", "target")
	}
	for _, c := range name {
		if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' ||
			c == '_' || c == '-' || c == '.') {
			return apierr.NewCode(apierr.InvalidRequest,
				"target name may only contain [A-Za-z0-9_.-]").WithDetails("parameter", name)
		}
	}
	return nil
}
