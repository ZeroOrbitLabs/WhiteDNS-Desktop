package security

import (
	"slices"
	"testing"
)

func TestAutoDetectMethodsNeverDowngrades(t *testing.T) {
	cases := map[int][]int{
		0: {0, 1, 2, 3, 4, 5},
		1: {1, 3, 4, 5},
		2: {2, 3, 4, 5},
		3: {3, 4, 5},
		4: {3, 4, 5},
		5: {3, 4, 5},
	}
	for configured, want := range cases {
		if got := AutoDetectMethods(configured); !slices.Equal(got, want) {
			t.Fatalf("AutoDetectMethods(%d) = %v, want %v", configured, got, want)
		}
	}
}
