package guidg

import (
	"testing"

	"github.com/DemiCloud/DemiBase/bom"
)

func TestSBOMText(t *testing.T) {
	tests := []struct {
		name string
		in   []bom.Component
		want string
	}{
		{"empty", nil, ""},
		{"versioned and unversioned", []bom.Component{
			{Name: "Go", Version: "1.26.0"},
			{Name: "example.com/local"},
		}, "Go 1.26.0\nexample.com/local"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := sbomText(tc.in); got != tc.want {
				t.Errorf("sbomText = %q, want %q", got, tc.want)
			}
		})
	}
}
