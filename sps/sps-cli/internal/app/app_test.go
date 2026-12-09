package app

import (
	"reflect"
	"testing"

	"github.com/Open-Cosmic-Project/Pkg/sps/internal/cli"
)

func args(t *testing.T, in ...string) []string {
	c, err := cli.Parse(in)
	if err != nil {
		t.Fatal(err)
	}
	a, err := Args(c, "/r")
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func TestArgs(t *testing.T) {
	cases := []struct {
		in   []string
		want []string
	}{
		{[]string{"-B", "d", "-o", "o", "--key", "k"}, []string{"build", "--src", "d", "--out", "o", "--key", "k"}},
		{[]string{"-U", "a.sps", "--keys", "K"}, []string{"install", "--root", "/r", "--keys", "K", "--", "a.sps"}},
		{[]string{"-U", "--allow-unsigned", "a.sps"}, []string{"install", "--root", "/r", "--allow-unsigned", "--", "a.sps"}},
		{[]string{"-Ql", "x"}, []string{"query", "--root", "/r", "--list", "--", "x"}},
		{[]string{"-R", "x", "y"}, []string{"remove", "--root", "/r", "--", "x", "y"}},
	}
	for _, c := range cases {
		if got := args(t, c.in...); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%v: got %v want %v", c.in, got, c.want)
		}
	}
}

func TestArgsCannotInjectOptions(t *testing.T) {
	// un id o archivo que parezca opción del motor va después de "--" y no se interpreta como tal
	got := args(t, "-R", "--", "--root=/")
	if got[len(got)-2] != "--" || got[len(got)-1] != "--root=/" {
		t.Fatalf("%v", got)
	}
}

func TestSyncNotYet(t *testing.T) {
	c, _ := cli.Parse([]string{"-Syu"})
	if _, err := Args(c, "/"); err == nil {
		t.Fatal("-S aún no existe")
	}
}
