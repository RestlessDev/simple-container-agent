// SPDX-License-Identifier: Apache-2.0

package apitypes

import (
	"errors"
	"fmt"
	"time"
)

// Host restart states (guide §18.6).
const (
	HostRestartNotNeeded  = "not_needed"
	HostRestartNeeded     = "needed"    // needed, but no restart is planned (policy off)
	HostRestartScheduled  = "scheduled" // planned for scheduled_at
	HostRestartRestarting = "restarting"
)

// Who set scheduled_at.
const (
	ScheduledByAgent        = "agent"
	ScheduledByControlPlane = "control_plane"
)

// HostRestart is the host's pending restart: GET /agent/host-restart,
// the heartbeat's host_restart and the data of the host.restart_* events
// (guide §18.6).
type HostRestart struct {
	State string `json:"state"`
	// Reasons are the packages that asked for the restart (may be empty).
	Reasons     []string   `json:"reasons"`
	NeededSince *time.Time `json:"needed_since"`
	ScheduledAt *time.Time `json:"scheduled_at"`
	// LatestAt is the latest time the restart can be delayed to.
	LatestAt    *time.Time `json:"latest_at"`
	ScheduledBy string     `json:"scheduled_by,omitempty"`
}

// HostRestartRequest is the body of PUT /agent/host-restart: move the
// planned restart (guide §18.6).
type HostRestartRequest struct {
	ScheduledAt time.Time `json:"scheduled_at"`
}

// HostRestarted is the data of the host.restarted event (guide §18.6).
type HostRestarted struct {
	// Planned is false when something other than the agent restarted the
	// host.
	Planned     bool                 `json:"planned"`
	BootedAt    time.Time            `json:"booted_at"`
	Deployments HeartbeatDeployments `json:"deployments"`
	// NotRunning names the deployments that did not come back completely.
	NotRunning []string `json:"not_running"`
}

// HostRestartPolicy is the fleet config's host_restarts: whether and when
// agents restart their host for updates that need it (guide §18.6). Zero
// fields take the defaults of WithDefaults.
type HostRestartPolicy struct {
	Enabled bool `json:"enabled"`
	// WindowStart is the local time ("HH:MM") the nightly window opens.
	WindowStart string `json:"window_start,omitempty"`
	// WindowMinutes is its length. Each agent picks its own minute in it,
	// so a fleet does not restart all at once.
	WindowMinutes int `json:"window_minutes,omitempty"`
	// Timezone is the IANA zone of WindowStart.
	Timezone string `json:"timezone,omitempty"`
	// NoticeHours is the least time between noticing and restarting.
	NoticeHours *int `json:"notice_hours,omitempty"`
	// MaxDelayHours is how far past the first planned time the control
	// plane may move the restart.
	MaxDelayHours *int `json:"max_delay_hours,omitempty"`
}

// Host restart policy limits: 30 days of notice and of delay.
const maxHostRestartHours = 720

// WithDefaults fills the unset fields: 03:00 UTC, a 60 minute window, 24 h
// of notice and up to 7 days of delay.
func (p HostRestartPolicy) WithDefaults() HostRestartPolicy {
	if p.WindowStart == "" {
		p.WindowStart = "03:00"
	}
	if p.WindowMinutes == 0 {
		p.WindowMinutes = 60
	}
	if p.Timezone == "" {
		p.Timezone = "UTC"
	}
	if p.NoticeHours == nil {
		n := 24
		p.NoticeHours = &n
	}
	if p.MaxDelayHours == nil {
		n := 168
		p.MaxDelayHours = &n
	}
	return p
}

// Validate checks the policy after defaults.
func (p HostRestartPolicy) Validate() error {
	p = p.WithDefaults()
	if _, err := time.Parse("15:04", p.WindowStart); err != nil {
		return errors.New("apitypes: host_restarts.window_start must be HH:MM")
	}
	if p.WindowMinutes < 1 || p.WindowMinutes > 1440 {
		return errors.New("apitypes: host_restarts.window_minutes must be within 1..1440")
	}
	if _, err := time.LoadLocation(p.Timezone); err != nil || p.Timezone == "Local" {
		return fmt.Errorf("apitypes: host_restarts.timezone %q is not an IANA time zone", p.Timezone)
	}
	if *p.NoticeHours < 0 || *p.NoticeHours > maxHostRestartHours {
		return errors.New("apitypes: host_restarts.notice_hours must be within 0..720")
	}
	if *p.MaxDelayHours < 0 || *p.MaxDelayHours > maxHostRestartHours {
		return errors.New("apitypes: host_restarts.max_delay_hours must be within 0..720")
	}
	return nil
}
