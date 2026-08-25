package model

import (
	"errors"
	"testing"
)

func TestStateMachinesRejectIllegalMoves(t *testing.T) {
	if !CanTransitionBatch(BatchReceiving, BatchVerifying) {
		t.Fatal("receiving must enter verification")
	}
	if CanTransitionBatch(BatchSealed, BatchVerifying) || !BatchSealed.Terminal() {
		t.Fatal("sealed batch must be terminal")
	}
	if !CanTransitionRecord(RecordExpired, RecordVerified) {
		t.Fatal("expired record should be recoverable")
	}
	if CanTransitionRecord(RecordMissing, RecordExpired) {
		t.Fatal("missing record cannot jump to expired")
	}
	if !CanTransitionChain(ChainBroken, ChainComplete) || CanTransitionChain(ChainComplete, ChainBroken) {
		t.Fatal("chain transitions do not match repair semantics")
	}
	if !CanTransitionSnapshot(SnapshotPublished, SnapshotSuperseded) || CanTransitionSnapshot(SnapshotSuperseded, SnapshotPublished) {
		t.Fatal("snapshot publication must be one-way")
	}
}

func TestStatusForErrorUsesDomainSentinels(t *testing.T) {
	if got := StatusForError(errors.Join(ErrConflict, errors.New("detail"))); got != 409 {
		t.Fatalf("conflict status = %d, want 409", got)
	}
	if got := StatusForError(ErrInvalidName); got != 400 {
		t.Fatalf("invalid-name status = %d, want 400", got)
	}
	if got := StatusForError(errors.New("unexpected")); got != 500 {
		t.Fatalf("unknown status = %d, want 500", got)
	}
}
