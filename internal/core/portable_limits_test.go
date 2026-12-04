package core

import (
	"bytes"
	"errors"
	"testing"

	"github.com/OvertCMS/overt-cms-core/internal/domain"
)

func TestExportStopsAtImportLimits(t *testing.T) {
	// Include the record delimiter, just as the importer does.
	const line = "{\"type\":\"site\",\"data\":{}}\n"
	for _, tc := range []struct {
		name    string
		bytes   int
		records int
		code    string
	}{
		{"bytes", MaxPortableArchiveBytes - len(line), 0, "export_too_large"},
		{"records", 0, maxPortableRecords - 1, "export_limit_exceeded"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var dst bytes.Buffer
			w := portableArchiveWriter{dst: &dst, bytesWritten: tc.bytes, recordsWritten: tc.records}
			if err := w.writeRecord("site", struct{}{}); err != nil {
				t.Fatalf("record at limit: %v", err)
			}
			err := w.writeRecord("site", struct{}{})
			var apiErr *domain.APIError
			if !errors.As(err, &apiErr) || apiErr.Code != tc.code {
				t.Fatalf("first record beyond limit: %v", err)
			}
			if dst.String() != line {
				t.Fatalf("unexpected archive contents: %q", dst.String())
			}
		})
	}

	t.Run("single_record_over_4MiB_rejected", func(t *testing.T) {
		var dst bytes.Buffer
		w := portableArchiveWriter{dst: &dst}
		oversized := map[string]string{"blob": string(bytes.Repeat([]byte("a"), maxPortableRecordBytes))}
		err := w.writeRecord("entry", oversized)
		var apiErr *domain.APIError
		if !errors.As(err, &apiErr) || apiErr.Code != "export_too_large" {
			t.Fatalf("expected export_too_large for record exceeding 4 MiB, got: %v", err)
		}
	})
}
