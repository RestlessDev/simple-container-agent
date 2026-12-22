// SPDX-License-Identifier: Apache-2.0

package apitypes

import "testing"

func TestHostRestartPolicy_Validate(t *testing.T) {
	n := func(i int) *int { return &i }
	for name, c := range map[string]struct {
		p  HostRestartPolicy
		ok bool
	}{
		"defaults":     {HostRestartPolicy{Enabled: true}, true},
		"zero notice":  {HostRestartPolicy{NoticeHours: n(0), MaxDelayHours: n(0)}, true},
		"bad time":     {HostRestartPolicy{WindowStart: "25:00"}, false},
		"bad zone":     {HostRestartPolicy{Timezone: "Mars/Olympus"}, false},
		"local zone":   {HostRestartPolicy{Timezone: "Local"}, false},
		"long window":  {HostRestartPolicy{WindowMinutes: 1441}, false},
		"minus notice": {HostRestartPolicy{NoticeHours: n(-1)}, false},
		"long delay":   {HostRestartPolicy{MaxDelayHours: n(721)}, false},
	} {
		if err := c.p.Validate(); (err == nil) != c.ok {
			t.Errorf("%s: Validate = %v, want ok=%v", name, err, c.ok)
		}
	}
}
