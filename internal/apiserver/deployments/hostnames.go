// SPDX-License-Identifier: Apache-2.0

package deployments

import (
	"net/http"
	"strings"

	"github.com/RestlessDev/simple-container-agent/code/internal/apierr"
	"github.com/RestlessDev/simple-container-agent/code/internal/apiserver"
	"github.com/RestlessDev/simple-container-agent/code/pkg/apitypes"
)

// hostnamesList handles GET /hostnames: the full hostname table
// (guide §11.3).
func (h *handlers) hostnamesList(w http.ResponseWriter, r *http.Request) {
	rows, err := h.d.Hostnames.All(r.Context())
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	apiserver.WriteJSON(w, http.StatusOK, apitypes.List[apitypes.HostnameRow]{Items: rows})
}

// hostnamesGet handles GET /hostnames/{name}: the rows for one name.
// Wildcard entries (*.hosts.example.com) match a concrete name: exact
// match first, then a wildcard whose suffix equals the name minus its
// first label (guide §11.3; the wildcard depth is one label).
func (h *handlers) hostnamesGet(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	if !apitypes.ValidHostname(name) {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.InvalidRequest, "invalid hostname").
			WithDetails("parameter", "hostname"))
		return
	}
	rows, err := h.d.Hostnames.All(r.Context())
	if err != nil {
		apiserver.WriteError(w, r, err)
		return
	}
	matched := matchHostname(rows, name)
	if len(matched) == 0 {
		apiserver.WriteError(w, r, apierr.NewCode(apierr.NotFound, "no such hostname"))
		return
	}
	apiserver.WriteJSON(w, http.StatusOK, apitypes.List[apitypes.HostnameRow]{Items: matched})
}

// matchHostname returns the rows for name: exact matches first, then
// wildcard entries whose suffix equals name minus its first label.
func matchHostname(rows []apitypes.HostnameRow, name string) []apitypes.HostnameRow {
	var exact, wild []apitypes.HostnameRow
	suffix := name[strings.Index(name, ".")+1:]
	for _, row := range rows {
		if row.Hostname == name {
			exact = append(exact, row)
			continue
		}
		if strings.HasPrefix(row.Hostname, "*.") && row.Hostname[2:] == suffix {
			wild = append(wild, row)
		}
	}
	if len(exact) > 0 {
		return exact
	}
	return wild
}
