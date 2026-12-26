package pipeline

import (
	"crypto/sha256"
	"testing"
)

func TestCommandSequenceHash(t *testing.T) {
	commands := []string{"ab", "c"}
	got := CommandSequenceHash(commands)
	want := sha256.Sum256([]byte("\x00\x00\x00\x00\x00\x00\x00\x02ab\x00\x00\x00\x00\x00\x00\x00\x01c"))
	if got != want {
		t.Fatalf("got %x, want %x", got, want)
	}
	if got == CommandSequenceHash([]string{"c", "ab"}) || got == CommandSequenceHash([]string{"a", "bc"}) {
		t.Fatal("different order or command boundaries produced the same hash")
	}
	if CommandSequenceHash(nil) != CommandSequenceHash([]string{}) {
		t.Fatal("empty and nil sequences should match")
	}
	if CommandSequenceHash(nil) == CommandSequenceHash([]string{""}) {
		t.Fatal("empty sequence and a sequence containing an empty command should differ")
	}
}
