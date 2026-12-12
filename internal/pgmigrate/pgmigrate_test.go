package pgmigrate

import (
	"context"
	"testing"
	"testing/fstest"
)

func TestApplyRejectsUnsafeTableName(t *testing.T) {
	// Validation happens before the pool is touched, so a nil pool is fine here.
	for _, bad := range []string{"", "x; DROP TABLE y", "Mixed", "a-b", "1abc"} {
		if err := Apply(context.Background(), nil, fstest.MapFS{}, ".", bad); err == nil {
			t.Errorf("table name %q should be rejected", bad)
		}
	}
}
