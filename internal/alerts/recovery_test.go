// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Brad Hager and contributors
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU Affero General Public License as published by the
// Free Software Foundation, either version 3 of the License, or (at your
// option) any later version. See the LICENSE file for details.

package alerts

import (
	"context"
	"database/sql"
	"path/filepath"
	"testing"
	"time"

	"github.com/bhager42/teslachargingmonitor/internal/store"
)

// A failed save must not leave the alert marked as sent in memory.
func TestAlertSurvivesFailedSave(t *testing.T) {
	ctx := context.Background()
	path := filepath.Join(t.TempDir(), "tcmon.db")
	st, err := store.Open(ctx, path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = st.Close() })
	d, err := st.CreateDevice(ctx, store.NewDevice("Garage", "192.168.1.17"), t0)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := sql.Open("sqlite", "file:"+path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	exec := func(q string) {
		t.Helper()
		if _, err := raw.ExecContext(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	exec(`CREATE TRIGGER fail BEFORE INSERT ON alert_events BEGIN SELECT RAISE(ABORT, 'disk full'); END`)
	e := New(st, nil)
	if _, err := e.Process(ctx, update(d, withHandle(idle(t0), 60))); err == nil {
		t.Fatal("save error not reported")
	}
	if a := e.Active(d.ID); len(a) != 0 {
		t.Errorf("unsaved alert is active: %+v", a)
	}
	exec(`DROP TRIGGER fail`)
	ns, err := e.Process(ctx, update(d, withHandle(idle(t0.Add(time.Hour)), 60)))
	if err != nil || len(ns) != 1 || ns[0].Kind != KindFiring {
		t.Errorf("after recovery: %+v %v", ns, err)
	}
}

func TestDisablingRuleEndsItsAlert(t *testing.T) {
	ctx := context.Background()
	st, d := openStore(t)
	def, _ := Lookup("handle_temp_high")
	off := def.DefaultConfig()
	off.Enabled = false

	e := New(st, nil)
	fire := func(e *Engine, at time.Time) {
		t.Helper()
		if _, err := e.Process(ctx, update(d, withHandle(idle(at), 60))); err != nil || len(e.Active(d.ID)) != 1 {
			t.Fatalf("not firing: %+v %v", e.Active(d.ID), err)
		}
	}
	fire(e, t0)
	if err := e.SetConfig(ctx, def.Key, 0, off, t0); err != nil {
		t.Fatal(err)
	}
	if a := e.Active(d.ID); len(a) != 0 {
		t.Errorf("active after disabling: %+v", a)
	}
	// Also after a restart.
	e2 := New(st, nil)
	if err := e2.Load(ctx); err != nil || len(e2.Active(d.ID)) != 0 {
		t.Errorf("active after restart: %+v %v", e2.Active(d.ID), err)
	}

	// Disabled by another process (the CLI): the next poll ends the alert.
	if err := e.SetConfig(ctx, def.Key, 0, def.DefaultConfig(), t0); err != nil {
		t.Fatal(err)
	}
	fire(e, t0.Add(time.Hour))
	if err := New(st, nil).SetConfig(ctx, def.Key, 0, off, t0); err != nil {
		t.Fatal(err)
	}
	if ns, err := e.Process(ctx, update(d, withHandle(idle(t0.Add(2*time.Hour)), 60))); err != nil || len(ns) != 0 || len(e.Active(d.ID)) != 0 {
		t.Errorf("after CLI change: %+v %v %+v", ns, err, e.Active(d.ID))
	}
	// Another rule's settings do not end an alert.
	if err := e.SetConfig(ctx, def.Key, 0, def.DefaultConfig(), t0); err != nil {
		t.Fatal(err)
	}
	fire(e, t0.Add(3*time.Hour))
	other, _ := Lookup("firmware_stale")
	if err := e.SetConfig(ctx, other.Key, 0, other.DefaultConfig(), t0); err != nil || len(e.Active(d.ID)) != 1 {
		t.Errorf("unrelated rule ended the alert: %v", err)
	}
}

func TestNewDeviceDoesNotInheritAlerts(t *testing.T) {
	ctx := context.Background()
	st, d := openStore(t)
	e := New(st, nil)
	if _, err := e.Process(ctx, update(d, withHandle(idle(t0), 60))); err != nil {
		t.Fatal(err)
	}
	if err := st.DeleteDevice(ctx, d.ID); err != nil {
		t.Fatal(err)
	}
	n, err := st.CreateDevice(ctx, store.NewDevice("New", "192.168.1.18"), t0)
	if err != nil {
		t.Fatal(err)
	}
	if a := e.Active(n.ID); n.ID == d.ID || len(a) != 0 {
		t.Errorf("new device %d (old %d) has alerts %+v", n.ID, d.ID, a)
	}
}

func TestEscalationDuringSnooze(t *testing.T) {
	m, h := time.Minute, time.Hour
	got := run(t, "handle_temp_high", nil, []sample{
		{in: withHandle(idle(t0), 60)},
		{in: withHandle(idle(t0.Add(10*m)), 75), snoozed: true},
		{in: withHandle(idle(t0.Add(20*m)), 75), snoozed: true},
		{in: withHandle(idle(t0.Add(30*m)), 75)}, // snooze over: told now
		{in: withHandle(idle(t0.Add(40*m)), 75)},
		{in: withHandle(idle(t0.Add(7*h)), 75), snoozed: true}, // reminder due
		{in: withHandle(idle(t0.Add(8*h)), 75)},
	})
	eq(t, got, []string{"firing:warning", "escalated:critical(suppressed)", "", "escalated:critical", "", "", "repeat:critical"})

	// Back to a warning before the snooze ends: nothing more to say.
	got = run(t, "handle_temp_high", nil, []sample{
		{in: withHandle(idle(t0), 60)},
		{in: withHandle(idle(t0.Add(10*m)), 75), snoozed: true},
		{in: withHandle(idle(t0.Add(20*m)), 60), snoozed: true},
		{in: withHandle(idle(t0.Add(30*m)), 60)},
	})
	eq(t, got, []string{"firing:warning", "escalated:critical(suppressed)", "", ""})
}

// State saved before notified_severity existed must not cause a second
// notice after an upgrade.
func TestStateWithoutNotifiedSeverity(t *testing.T) {
	def, _ := Lookup("handle_temp_high")
	st := &State{Status: StatusFiring, Severity: Critical, Notified: true, BreachStart: t0, LastNotify: t0, LastSample: t0}
	if out := step(def, def.DefaultConfig(), withHandle(idle(t0.Add(time.Hour)), 75), st, false); len(out) != 0 {
		t.Errorf("notices = %+v", out)
	}
}
