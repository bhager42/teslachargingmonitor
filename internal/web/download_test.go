// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Brad Hager and contributors
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU Affero General Public License as published by the
// Free Software Foundation, either version 3 of the License, or (at your
// option) any later version. See the LICENSE file for details.

package web

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/bhager42/teslachargingmonitor/internal/store"
	"github.com/bhager42/teslachargingmonitor/internal/wallconnector"
	"github.com/bhager42/teslachargingmonitor/internal/wcsim"
)

// A download that takes longer than the server's write timeout completes.
func TestSendFileOutlastsWriteTimeout(t *testing.T) {
	const size = 8 << 20
	path := filepath.Join(t.TempDir(), "big")
	if err := os.WriteFile(path, make([]byte, size), 0o600); err != nil {
		t.Fatal(err)
	}
	for _, h2 := range []bool{false, true} {
		done := make(chan error, 1)
		ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = http.NewResponseController(w).SetWriteDeadline(time.Time{})
			f, err := os.Open(path) //nolint:gosec // test file
			if err != nil {
				done <- err
				return
			}
			defer func() { _ = f.Close() }()
			time.Sleep(300 * time.Millisecond) // the database copy
			done <- sendFile(&statusWriter{ResponseWriter: w}, f)
		}))
		ts.Config.WriteTimeout = 200 * time.Millisecond
		ts.EnableHTTP2 = h2
		ts.StartTLS()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, ts.URL, nil)
		if err != nil {
			t.Fatal(err)
		}
		resp, err := ts.Client().Do(req)
		if err != nil {
			t.Fatalf("h2=%v: %v", h2, err)
		}
		time.Sleep(300 * time.Millisecond) // a slow client
		n, err := io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
		if n != size || err != nil || resp.ContentLength != size {
			t.Errorf("h2=%v: got %d of %d bytes (Content-Length %d), %v", h2, n, size, resp.ContentLength, err)
		}
		if err := <-done; err != nil {
			t.Errorf("h2=%v: %v", h2, err)
		}
		ts.Close()
	}
}

// probeWriter uses the database during the first write to the client.
type probeWriter struct {
	*httptest.ResponseRecorder
	st     *store.Store
	probed bool
	err    error
}

func (p *probeWriter) Write(b []byte) (int, error) {
	if !p.probed {
		p.probed = true
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_, p.err = p.st.Devices(ctx)
	}
	return p.ResponseRecorder.Write(b)
}

// A client that reads the CSV slowly must not hold up polling, which needs
// the store's only database connection.
func TestExportDoesNotHoldDatabase(t *testing.T) {
	f := newFull(t)
	d := f.addDevice()
	sc, _ := wcsim.Lookup("charging")
	st, _ := sc.State(time.Hour)
	const rows = 200 // more than the CSV writer buffers
	for i := range rows {
		if err := f.st.SaveSnapshot(t.Context(), d.ID, &wallconnector.Snapshot{FetchedAt: f.clk.now().Add(-time.Duration(i+1) * time.Minute),
			Version: st.Version, Vitals: st.Vitals, Lifetime: st.Lifetime, WifiStatus: st.WifiStatus,
			Reports: map[wallconnector.Endpoint]wallconnector.Report{}}, nil, 1, 0); err != nil {
			t.Fatal(err)
		}
	}
	r := httptest.NewRequest(http.MethodGet, "https://192.168.1.10:8443/devices/"+itoa(d.ID)+"/export.csv?range=24h", nil)
	r.RemoteAddr = "192.168.1.50:51000"
	cookie(f.c)(r)
	w := &probeWriter{ResponseRecorder: httptest.NewRecorder(), st: f.st}
	f.srv.Handler().ServeHTTP(w, r)
	if w.Code != http.StatusOK || strings.Count(w.Body.String(), "\n") != rows+1 || w.Header().Get("Content-Length") != itoa(int64(w.Body.Len())) {
		t.Errorf("export = %d, %d bytes, Content-Length %q", w.Code, w.Body.Len(), w.Header().Get("Content-Length"))
	}
	if !w.probed || w.err != nil {
		t.Errorf("database unavailable during the download: %v", w.err)
	}
	if left, _ := filepath.Glob(filepath.Join(f.dir, ".export-*")); len(left) != 0 {
		t.Errorf("temporary files left: %v", left)
	}
}
