package canonjson

import "testing"

func TestNormalize(t *testing.T) {
	tests := []struct{ name, in, want string }{
		{"sorts keys at every level", `{"b":{"z":1,"a":2},"a":[{"y":1,"x":2}]}`, `{"a":[{"x":2,"y":1}],"b":{"a":2,"z":1}}`},
		{"drops whitespace", "{ \"a\" : [ 1 , 2 ] }\n", `{"a":[1,2]}`},
		{"keeps number literals", `{"a":1.50,"b":1e3,"c":12345678901234567890}`, `{"a":1.50,"b":1e3,"c":12345678901234567890}`},
		{"does not escape HTML", `{"a":"<b>&"}`, `{"a":"<b>&"}`},
		{"decodes escapes to one form", `{"\u0061":"\u0062"}`, `{"a":"b"}`},
		{"scalars", `"x"`, `"x"`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := Normalize([]byte(tt.in))
			if err != nil {
				t.Fatal(err)
			}
			if string(got) != tt.want {
				t.Errorf("got  %s\nwant %s", got, tt.want)
			}
		})
	}
}

func TestNormalizeRejectsInvalidInput(t *testing.T) {
	for _, in := range []string{``, `{`, `{"a":1} {"b":2}`, `{"a":1}x`} {
		if _, err := Normalize([]byte(in)); err == nil {
			t.Errorf("Normalize(%q) succeeded", in)
		}
	}
}

func TestMarshalStruct(t *testing.T) {
	got, err := Marshal(struct {
		Z string  `json:"z"`
		A float64 `json:"a"`
	}{"<x>", 1.5})
	if err != nil {
		t.Fatal(err)
	}
	if want := `{"a":1.5,"z":"<x>"}`; string(got) != want {
		t.Errorf("got %s, want %s", got, want)
	}
}
