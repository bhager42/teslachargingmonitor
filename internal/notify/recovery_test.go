// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Brad Hager and contributors
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU Affero General Public License as published by the
// Free Software Foundation, either version 3 of the License, or (at your
// option) any later version. See the LICENSE file for details.

package notify

import (
	"context"
	"database/sql"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/bhager42/teslachargingmonitor/internal/alerts"
	"github.com/bhager42/teslachargingmonitor/internal/notify/smtpmock"
	"github.com/bhager42/teslachargingmonitor/internal/store"
)

func TestRefusedRecipientDoesNotStopOthers(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, smtpmock.Options{Reject: []string{"partner@example.com"}})
	ci := e.addChannel(t, nil)
	_ = e.d.Enqueue(ctx, []alerts.Notification{note("overcurrent", alerts.Critical, 1)})
	if err := e.d.DeliverDue(ctx); err != nil {
		t.Fatal(err)
	}
	msgs := e.smtp.Messages()
	if len(msgs) != 1 || !slices.Equal(msgs[0].To, []string{"me@example.com"}) {
		t.Fatalf("messages = %+v", msgs)
	}
	ds, _ := e.st.Deliveries(ctx, ci.ID, 1)
	info, _ := e.d.Channel(ctx, ci.ID)
	if ds[0].Status != store.DeliverySent || !strings.Contains(ds[0].LastError, "partner@example.com") ||
		info.LastSuccess == nil || info.ConsecutiveFailures != 1 || !strings.Contains(info.LastError, "partner@example.com") {
		t.Errorf("delivery = %+v, health = %+v", ds[0], info)
	}
	if err := e.d.Test(ctx, ci.ID); err == nil || !strings.Contains(Describe(err), "partner@example.com") {
		t.Errorf("test message error = %v", err)
	}
}

func TestDeferredRecipientIsRetriedAlone(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, smtpmock.Options{Defer: []string{"partner@example.com"}})
	ci := e.addChannel(t, nil)
	_ = e.d.Enqueue(ctx, []alerts.Notification{note("overcurrent", alerts.Critical, 1)})
	_ = e.d.DeliverDue(ctx)
	if ds, _ := e.st.Deliveries(ctx, ci.ID, 1); ds[0].Status != store.DeliveryPending {
		t.Fatalf("after attempt 1: %+v", ds[0])
	}
	e.clk.add(time.Minute)
	_ = e.d.DeliverDue(ctx)
	msgs := e.smtp.Messages()
	if len(msgs) != 2 || !slices.Equal(msgs[0].To, []string{"me@example.com"}) || !slices.Equal(msgs[1].To, []string{"partner@example.com"}) {
		t.Errorf("messages = %+v", msgs)
	}
	if ds, _ := e.st.Deliveries(ctx, ci.ID, 1); ds[0].Status != store.DeliverySent {
		t.Errorf("final = %+v", ds[0])
	}

	// The waiting recipient is removed from the channel meanwhile.
	e = newEnv(t, smtpmock.Options{Defer: []string{"partner@example.com"}})
	ci = e.addChannel(t, nil)
	_ = e.d.Enqueue(ctx, []alerts.Notification{note("overcurrent", alerts.Critical, 1)})
	_ = e.d.DeliverDue(ctx)
	cfg := cfgFor(e.smtp, SecurityStartTLS)
	cfg.To = []string{"me@example.com"}
	if _, err := e.d.UpdateEmailChannel(ctx, ci.ID, EmailSettings{Name: "Gmail", Enabled: true, MinSeverity: alerts.Info, Email: cfg}); err != nil {
		t.Fatal(err)
	}
	e.clk.add(time.Minute)
	_ = e.d.DeliverDue(ctx)
	if ds, _ := e.st.Deliveries(ctx, ci.ID, 1); ds[0].Status != store.DeliverySent || len(e.smtp.Messages()) != 1 {
		t.Errorf("removed recipient: %+v, %d messages", ds[0], len(e.smtp.Messages()))
	}
}

func TestUnwritableDatabaseDoesNotResend(t *testing.T) {
	ctx := context.Background()
	e := newEnv(t, smtpmock.Options{})
	ci := e.addChannel(t, nil)
	_ = e.d.Enqueue(ctx, []alerts.Notification{note("overcurrent", alerts.Critical, 1)})
	raw, err := sql.Open("sqlite", "file:"+e.dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	if _, err := raw.ExecContext(ctx, `
		CREATE TRIGGER f1 BEFORE UPDATE ON notify_channels BEGIN SELECT RAISE(ABORT, 'disk full'); END;
		CREATE TRIGGER f2 BEFORE UPDATE ON notify_deliveries BEGIN SELECT RAISE(ABORT, 'disk full'); END`); err != nil {
		t.Fatal(err)
	}
	// Let the worker run for a while after the first send, however long the
	// send itself takes on a slow machine.
	runCtx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	go func() {
		for runCtx.Err() == nil && len(e.smtp.Messages()) == 0 {
			time.Sleep(5 * time.Millisecond)
		}
		time.Sleep(300 * time.Millisecond)
		cancel()
	}()
	e.d.Run(runCtx, make(chan []alerts.Notification))
	if n := len(e.smtp.Messages()); n != 1 {
		t.Errorf("sent %d times", n)
	}
	if n := strings.Count(e.logs.String(), "delivering notifications"); n > 2 { // at start, and woken by Enqueue
		t.Errorf("worker tried %d times without waiting", n)
	}

	if err := e.d.DeliverDue(ctx); err == nil {
		t.Error("write error not reported")
	}
	if _, err := raw.ExecContext(ctx, `DROP TRIGGER f1; DROP TRIGGER f2`); err != nil {
		t.Fatal(err)
	}
	if err := e.d.DeliverDue(ctx); err != nil {
		t.Fatal(err)
	}
	ds, _ := e.st.Deliveries(ctx, ci.ID, 1)
	if ds[0].Status != store.DeliverySent || ds[0].Attempts != 1 || len(e.smtp.Messages()) != 1 {
		t.Errorf("after recovery: %+v, %d messages", ds[0], len(e.smtp.Messages()))
	}
}
