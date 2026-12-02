package cli

import "testing"

func TestParse(t *testing.T) {
	c, err := Parse([]string{"-Syu"})
	if err != nil || c.Op != 'S' || !c.Refresh || !c.SysUpgrade || len(c.Targets) != 0 {
		t.Fatalf("%+v %v", c, err)
	}
	c, err = Parse([]string{"-I", "foo", "bar", "--root", "/mnt"})
	if err != nil || c.Op != 'S' || c.Root != "/mnt" || len(c.Targets) != 2 {
		t.Fatalf("%+v %v", c, err)
	}
	c, err = Parse([]string{"-Bo", "out", "src"})
	if err != nil || c.Op != 'B' || c.Output != "out" || c.Targets[0] != "src" {
		t.Fatalf("%+v %v", c, err)
	}
	c, err = Parse([]string{"--sync", "--refresh", "--sysupgrade"})
	if err != nil || !c.Refresh || !c.SysUpgrade {
		t.Fatalf("%+v %v", c, err)
	}
	c, err = Parse([]string{"-U", "--allow-unsigned", "--", "-raro.sps"})
	if err != nil || !c.AllowUnsigned || c.Targets[0] != "-raro.sps" {
		t.Fatalf("%+v %v", c, err)
	}
}

func TestParseErrors(t *testing.T) {
	for _, bad := range [][]string{{}, {"-SR", "x"}, {"-Ry", "x"}, {"-Uu"}, {"-S", "-z"}, {"--nope"}, {"-So"}, {"-Q", "-o", "x"}, {"--root"}} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("debería fallar: %v", bad)
		}
	}
}

func TestSigningOptions(t *testing.T) {
	c, err := Parse([]string{"-B", "dir", "--key", "k.asc", "--passphrase-env=SPS_PW", "-o", "out"})
	if err != nil || c.Key != "k.asc" || c.PassEnv != "SPS_PW" {
		t.Fatalf("%+v %v", c, err)
	}
	c, err = Parse([]string{"-U", "x.sps", "--keys", "/etc/sps.d/keys"})
	if err != nil || c.Keys != "/etc/sps.d/keys" {
		t.Fatalf("%+v %v", c, err)
	}
	for _, bad := range [][]string{{"-Q", "--key", "k"}, {"-R", "x", "--keys", "d"}, {"-B", "d", "--keys", "d"}} {
		if _, err := Parse(bad); err == nil {
			t.Errorf("debería fallar: %v", bad)
		}
	}
}
