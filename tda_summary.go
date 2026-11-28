package omnislash

import "encoding/json"

// PersistencePair is one H1 feature of the Vietoris-Rips filtration over a
// delay-cloud reconstruction. It is defined in the root package so both the
// probe layer and the JSON /stats surface can share one wire shape without an
// import cycle.
type PersistencePair struct {
	Birth       float64 `json:"birth"`
	Death       float64 `json:"death"`
	Persistence float64 `json:"persistence"`
}

// TDASummary is the compact, JSON-serialisable topological "x-ray" of a
// candidate's latency series.
type TDASummary struct {
	Points         [][3]float64      `json:"points"`
	Pairs          []PersistencePair `json:"pairs"`
	Beta0          int               `json:"beta0"`
	Beta1          int               `json:"beta1"`
	MaxPersistence float64           `json:"max_persistence"`
	NoiseThreshold float64           `json:"noise_threshold"`
	Samples        int               `json:"samples"`
}

// MarshalJSON is explicit so audit writers and /stats share one wire shape.
func (s TDASummary) MarshalJSON() ([]byte, error) {
	type alias TDASummary
	return json.Marshal(alias(s))
}
