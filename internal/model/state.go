package model

// ValidTransitions defines the legal state-machine moves for batches,
// records, chains and snapshots. Moving to a state that is not allowed
// returns ErrConflict.
var ValidTransitions = map[BatchState][]BatchState{
	BatchReceiving:    {BatchVerifying, BatchInsufficient},
	BatchVerifying:    {BatchReceiving, BatchInsufficient, BatchConfirmed},
	BatchInsufficient: {BatchVerifying, BatchConfirmed, BatchSealed},
	// A confirmed batch may be re-verified after records are corrected; a
	// sealed batch is terminal and immutable.
	BatchConfirmed: {BatchSealed, BatchVerifying},
	BatchSealed:    {BatchReceiving},
}

var validRecordTransitions = map[RecordState][]RecordState{
	RecordRaw:      {RecordVerified, RecordExpired, RecordConflict, RecordMissing},
	RecordVerified: {RecordExpired, RecordConflict},
	RecordExpired:  {RecordVerified},
	RecordConflict: {RecordVerified},
	RecordMissing:  {RecordVerified},
}

var validChainTransitions = map[ChainState][]ChainState{
	ChainCandidate: {ChainComplete, ChainBroken, ChainRejected},
	ChainComplete:  {ChainRejected},
	ChainBroken:    {ChainComplete, ChainRejected},
	ChainRejected:  {},
}

var validSnapshotTransitions = map[SnapshotState][]SnapshotState{
	SnapshotDraft:      {SnapshotPublished},
	SnapshotPublished:  {SnapshotSuperseded},
	SnapshotSuperseded: {},
}

// CanTransitionBatch reports whether a batch may move from src to dst.
func CanTransitionBatch(src, dst BatchState) bool {
	for _, s := range ValidTransitions[src] {
		if s == dst {
			return true
		}
	}
	return false
}

// CanTransitionRecord reports whether a record may move from src to dst.
func CanTransitionRecord(src, dst RecordState) bool {
	for _, s := range validRecordTransitions[src] {
		if s == dst {
			return true
		}
	}
	return false
}

// CanTransitionChain reports whether a chain may move from src to dst.
func CanTransitionChain(src, dst ChainState) bool {
	for _, s := range validChainTransitions[src] {
		if s == dst {
			return true
		}
	}
	return false
}

// CanTransitionSnapshot reports whether a snapshot may move from src to dst.
func CanTransitionSnapshot(src, dst SnapshotState) bool {
	for _, s := range validSnapshotTransitions[src] {
		if s == dst {
			return true
		}
	}
	return false
}

// Terminal reports whether the state has no outgoing transitions.
func (b BatchState) Terminal() bool { return len(ValidTransitions[b]) == 0 }
