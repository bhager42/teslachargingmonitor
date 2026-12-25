// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright (C) 2026 Brad Hager and contributors
//
// This program is free software: you can redistribute it and/or modify it
// under the terms of the GNU Affero General Public License as published by the
// Free Software Foundation, either version 3 of the License, or (at your
// option) any later version. See the LICENSE file for details.

package web

import (
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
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
