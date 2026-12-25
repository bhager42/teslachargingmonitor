// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Brad Hager and contributors
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU Affero General Public License as published by the
// Free Software Foundation, either version 3 of the License, or (at your
// option) any later version. See the LICENSE file for details.

package store

import (
	"context"
	"testing"
	"time"
)

func TestDeletedIDsAreNotReused(t *testing.T) {
	ctx := context.Background()
	s := openTest(t)
	box := testBox(t)
	g := addGateway(t, s, box)
	if err := s.DeleteGateway(ctx, g.ID); err != nil {
		t.Fatal(err)
	}
	if g2 := addGateway(t, s, box); g2.ID <= g.ID {
		t.Errorf("gateway id %d after deleting %d", g2.ID, g.ID)
	}
	last := int64(0)
	for range 3 {
		d, err := s.CreateDevice(ctx, NewDevice("Garage", "192.168.1.17"), time.Now())
		if err != nil {
			t.Fatal(err)
		}
		if d.ID <= last {
			t.Errorf("device id %d after deleting %d", d.ID, last)
		}
		last = d.ID
		if err := s.DeleteDevice(ctx, d.ID); err != nil {
			t.Fatal(err)
		}
	}
}
