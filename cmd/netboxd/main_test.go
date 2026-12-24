package main

import "testing"

func TestVersionNonEmpty(t *testing.T) {
	if version == "" {
		t.Fatal("version must not be empty")
	}
}
