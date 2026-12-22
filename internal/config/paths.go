package config

import (
	"reflect"
	"strings"
)

// Key paths of config.yaml ("edge.acme_email") over the Config type, for the dashboard settings.

// typeByPath is the Go type of the key at a dotted path (no list indexes): structs and pointers to
// structs are descended into by yaml key; a list of structs by its element ("users.role").
func typeByPath(t reflect.Type, path string) (reflect.Type, bool) {
	for _, seg := range strings.Split(path, ".") {
		for t.Kind() == reflect.Pointer || t.Kind() == reflect.Slice {
			t = t.Elem()
		}
		if t.Kind() != reflect.Struct {
			return nil, false
		}
		f, ok := fieldByKey(t, seg)
		if !ok {
			return nil, false
		}
		t = f.Type
	}
	return t, true
}

func fieldByKey(t reflect.Type, key string) (reflect.StructField, bool) {
	for i := 0; i < t.NumField(); i++ {
		if f := t.Field(i); key != "" && yamlKey(f) == key {
			return f, true
		}
	}
	return reflect.StructField{}, false
}

// fieldByPath is the field at a dotted path of the struct v points to (Movable paths go through
// structs only).
func fieldByPath(v reflect.Value, path string) (reflect.Value, bool) {
	for _, seg := range strings.Split(path, ".") {
		for v.Kind() == reflect.Pointer {
			if v.IsNil() {
				return reflect.Value{}, false
			}
			v = v.Elem()
		}
		if v.Kind() != reflect.Struct {
			return reflect.Value{}, false
		}
		f, ok := fieldByKey(v.Type(), seg)
		if !ok {
			return reflect.Value{}, false
		}
		v = v.FieldByIndex(f.Index)
	}
	return v, true
}

// cfgField is the field of c at a Movable path.
func cfgField(c *Config, path string) reflect.Value {
	v, ok := fieldByPath(reflect.ValueOf(c), path)
	if !ok {
		panic("config: not a key path of Config: " + path) // Movable is checked against Config by a test
	}
	return v
}

// movableOf is the Movable path that a key path ("edge.base_domains[2].domain") is at or under.
func movableOf(path string) (string, bool) {
	for _, k := range Movable {
		if rest, ok := strings.CutPrefix(path, k.Path); ok && (rest == "" || rest[0] == '.' || rest[0] == '[') {
			return k.Path, true
		}
	}
	return "", false
}

// movableParent reports whether path is a proper parent of a Movable path ("edge", "server.start_gate").
func movableParent(path string) bool {
	for _, k := range Movable {
		if strings.HasPrefix(k.Path, path+".") {
			return true
		}
	}
	return false
}

// movableIndex is path's position in Movable (-1: not Movable).
func movableIndex(path string) int {
	for i, k := range Movable {
		if k.Path == path {
			return i
		}
	}
	return -1
}
