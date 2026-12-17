package compliance

import (
	"testing"

	"go.yaml.in/yaml/v3"
)

func TestNodeJSON(t *testing.T) {
	t.Parallel()

	in := `
b: 1
a: [300.0, 1.5, 300, "300", true, null, ~, 0x10]
c: {z: x, y: &anchor 2, w: *anchor}
`
	var n yaml.Node
	if err := yaml.Unmarshal([]byte(in), &n); err != nil {
		t.Fatal(err)
	}

	got, err := NodeJSON(&n)
	if err != nil {
		t.Fatal(err)
	}

	want := `{"b":1,"a":[300.0,1.5,300,"300",true,null,null,16],"c":{"z":"x","y":2,"w":2}}`
	if string(got) != want {
		t.Errorf("NodeJSON:\n got %s\nwant %s", got, want)
	}
}

func TestNodeJSONAliasCycle(t *testing.T) {
	t.Parallel()

	var n yaml.Node
	if err := yaml.Unmarshal([]byte("a: &loop [1, *loop]"), &n); err != nil {
		t.Skip("the YAML parser refuses the cycle itself:", err)
	}

	if got, err := NodeJSON(&n); err == nil {
		t.Errorf("NodeJSON = %s, want an error", got)
	}
}
