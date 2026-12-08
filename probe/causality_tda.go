package probe

import (
	"math"
	"sort"

	"github.com/skyrimdlyalohov-droid/omnislash"
)

// PersistencePair and TDASummary live in the root package so the same JSON
// shape can be used by probe results, daemon audit records and /stats.
type PersistencePair = omnislash.PersistencePair
type TDASummary = omnislash.TDASummary

// Layer 4 is deliberately point-sampled: Granger causality and the Vietoris-
// Rips filtration are only run on candidates that already passed Layers 2/3.
// Everything here is deterministic and standard-library only.

// GrangerCausalityScore returns the F-statistic testing whether the lagged
// micro-send series X improves the prediction of response delays Y beyond the
// lags of Y alone. A backend queue responding to the chunked sends gives a
// large F; unrelated proxy jitter gives a value near zero.
func GrangerCausalityScore(x, y []float64, p int) float64 {
	if len(x) < 3 || len(y) != len(x) {
		return 0
	}
	if p <= 0 {
		p = 2
	}
	n := len(y)
	if n < 3*p+2 {
		return 0
	}
	rows := n - p
	restricted := make([][]float64, rows)
	full := make([][]float64, rows)
	targets := make([]float64, rows)
	for t := 0; t < rows; t++ {
		i := t + p
		targets[t] = y[i]
		restricted[t] = make([]float64, p+1)
		restricted[t][0] = 1
		full[t] = make([]float64, 2*p+1)
		full[t][0] = 1
		for lag := 1; lag <= p; lag++ {
			restricted[t][lag] = y[i-lag]
			full[t][lag] = y[i-lag]
			full[t][p+lag] = x[i-lag]
		}
	}
	rssR, okR := residualSumSquares(restricted, targets)
	rssF, okF := residualSumSquares(full, targets)
	if !okR || !okF || rssF <= 1e-12 {
		return 0
	}
	denomDF := rows - (2*p + 1)
	if denomDF <= 0 {
		return 0
	}
	f := ((rssR - rssF) / float64(p)) / (rssF / float64(denomDF))
	if f <= 0 || math.IsNaN(f) || math.IsInf(f, 0) {
		return 0
	}
	return f
}

// residualSumSquares solves OLS by normal equations with a tiny ridge so a
// short, correlated send series cannot make the linear system singular.
func residualSumSquares(design [][]float64, targets []float64) (float64, bool) {
	if len(design) == 0 || len(design) != len(targets) {
		return 0, false
	}
	d := len(design[0])
	if len(design) <= d {
		return 0, false
	}
	ata := make([][]float64, d)
	for i := range ata {
		ata[i] = make([]float64, 2*d)
		ata[i][d+i] = 1
	}
	atb := make([]float64, d)
	for r, row := range design {
		for i := 0; i < d; i++ {
			for j := 0; j < d; j++ {
				ata[i][j] += row[i] * row[j]
			}
			atb[i] += row[i] * targets[r]
		}
	}
	for i := 0; i < d; i++ {
		ata[i][i] += 1e-9
	}
	if !gaussJordanInverse(ata) {
		return 0, false
	}
	beta := make([]float64, d)
	for i := 0; i < d; i++ {
		for j := 0; j < d; j++ {
			beta[i] += ata[i][d+j] * atb[j]
		}
	}
	var rss float64
	for r, row := range design {
		pred := 0.0
		for i := 0; i < d; i++ {
			pred += row[i] * beta[i]
		}
		err := targets[r] - pred
		rss += err * err
	}
	return rss, true
}

const (
	// maxTDAPoints is a hard bound on the delay cloud. The Vietoris-Rips
	// filtration is super-cubic in the number of points, so a 64/128/1024
	// sample window must never reach the reducer directly: delayCloud
	// resamples to at most this many points before any quadratic allocation.
	// Worst case is ~4 ms for 32 points; anything larger is deliberately
	// downsampled instead of blocking a worker or blowing the p99 budget.
	maxTDAPoints      = 32
	maxTDAEdges       = 1800
	maxTDATriangles   = 6000
	tdaRadiusQuantile = 0.85
)

// ComputeTDA reconstructs the delay cloud Xi=(tau_i,tau_{i+1},tau_{i+2}),
// builds a Vietoris-Rips filtration, counts components with DSU and reduces the
// dim-1 boundary matrix over F2. Only H1 features whose persistence exceeds
// the noise threshold are reported as beta1.
func ComputeTDA(latencies []float64, noiseThreshold float64) TDASummary {
	summary := TDASummary{Pairs: []PersistencePair{}, Points: [][3]float64{}, Samples: len(latencies)}
	points := delayCloud(latencies)
	summary.Points = points
	n := len(points)
	if n < 4 {
		return summary
	}
	if noiseThreshold <= 0 {
		noiseThreshold = 1.5 * robustSpread(latencies)
	}
	if noiseThreshold <= 0 {
		noiseThreshold = 1
	}
	summary.NoiseThreshold = noiseThreshold

	type edge struct {
		i, j int
		d    float64
	}
	edges := make([]edge, 0, n*(n-1)/2)
	for i := 0; i < n; i++ {
		for j := i + 1; j < n; j++ {
			edges = append(edges, edge{i, j, distance3(points[i], points[j])})
		}
	}
	sort.Slice(edges, func(a, b int) bool { return edges[a].d < edges[b].d })
	if len(edges) == 0 {
		return summary
	}
	idx := int(tdaRadiusQuantile * float64(len(edges)-1))
	radius := math.Max(edges[idx].d, noiseThreshold*0.5)
	included := edges[:0]
	for _, e := range edges {
		if e.d <= radius && len(included) < maxTDAEdges {
			included = append(included, e)
		}
	}
	edges = included

	// beta0: union-find over the same filtration radius.
	dsu := newDSU(n)
	for _, e := range edges {
		dsu.union(e.i, e.j)
	}
	summary.Beta0 = dsu.components()

	edgeID := make(map[[2]int]int, len(edges))
	for k, e := range edges {
		edgeID[[2]int{e.i, e.j}] = k
	}

	type simplex struct {
		dim      int
		filt     float64
		boundary bitSet
	}
	simplices := make([]simplex, 0, n+len(edges)+maxTDATriangles)
	for i := 0; i < n; i++ {
		simplices = append(simplices, simplex{dim: 0, filt: 0})
	}
	for _, e := range edges {
		b := newBitSet(n)
		b.set(e.i)
		b.set(e.j)
		simplices = append(simplices, simplex{dim: 1, filt: e.d, boundary: b})
	}
	// Triangles are added only when all three Rips edges survived the radius
	// cut. Their filtration value is the largest edge length. Row indices for
	// dim-2 columns are offset by n so edge-rows cannot collide with vertex-rows.
	triangleCount := 0
	for i := 0; i < n && triangleCount < maxTDATriangles; i++ {
		for j := i + 1; j < n && triangleCount < maxTDATriangles; j++ {
			ij, okIJ := edgeID[[2]int{i, j}]
			if !okIJ {
				continue
			}
			for k := j + 1; k < n && triangleCount < maxTDATriangles; k++ {
				ik, okIK := edgeID[[2]int{i, k}]
				jk, okJK := edgeID[[2]int{j, k}]
				if !okIK || !okJK {
					continue
				}
				filt := math.Max(edges[ij].d, math.Max(edges[ik].d, edges[jk].d))
				b2 := newBitSet(n + len(edges))
				b2.set(n + ij)
				b2.set(n + ik)
				b2.set(n + jk)
				simplices = append(simplices, simplex{dim: 2, filt: filt, boundary: b2})
				triangleCount++
			}
		}
	}
	order := make([]int, len(simplices))
	for i := range order {
		order[i] = i
	}
	sort.SliceStable(order, func(a, b int) bool {
		if simplices[order[a]].filt == simplices[order[b]].filt {
			return simplices[order[a]].dim < simplices[order[b]].dim
		}
		return simplices[order[a]].filt < simplices[order[b]].filt
	})

	pivots := make(map[int]int) // pivot row -> owning simplex index
	// Edge columns that reduce to zero are the births of H1 classes. A
	// triangle's boundary names those edges, so the youngest such edge killed
	// by the triangle supplies the persistence pair.
	births := make(map[int]float64) // edge simplex index -> birth filtration
	for _, sidx := range order {
		s := simplices[sidx]
		column := append(bitSet(nil), s.boundary...)
		for {
			p := column.pivot()
			if p < 0 {
				break
			}
			owner, exists := pivots[p]
			if !exists {
				pivots[p] = sidx
				break
			}
			column.xor(simplices[owner].boundary)
		}
		if column.pivot() < 0 && s.dim == 1 {
			births[sidx] = s.filt
		}
		if s.dim == 2 {
			youngest := math.Inf(-1)
			for word := 0; word < len(s.boundary); word++ {
				bits := s.boundary[word]
				for bit := 0; bit < 64; bit++ {
					if bits&(uint64(1)<<uint(bit)) == 0 {
						continue
					}
					row := word*64 + bit
					if row < n {
						continue
					}
					if b, ok := births[row-n]; ok && b > youngest {
						youngest = b
					}
				}
			}
			if !math.IsInf(youngest, -1) && s.filt > youngest {
				summary.Pairs = append(summary.Pairs, PersistencePair{
					Birth: youngest, Death: s.filt, Persistence: s.filt - youngest,
				})
			}
		}
	}
	sort.Slice(summary.Pairs, func(a, b int) bool {
		return summary.Pairs[a].Persistence > summary.Pairs[b].Persistence
	})
	for _, pair := range summary.Pairs {
		if pair.Persistence > summary.MaxPersistence {
			summary.MaxPersistence = pair.Persistence
		}
		if pair.Persistence > noiseThreshold {
			summary.Beta1++
		}
	}
	return summary
}

func delayCloud(latencies []float64) [][3]float64 {
	if len(latencies) < 3 {
		return nil
	}
	step := 1
	if len(latencies) > maxTDAPoints+2 {
		step = (len(latencies) - 2) / (maxTDAPoints - 1)
		if step < 1 {
			step = 1
		}
	}
	points := make([][3]float64, 0, maxTDAPoints)
	for i := 0; i+2 < len(latencies); i += step {
		points = append(points, [3]float64{latencies[i], latencies[i+1], latencies[i+2]})
		if len(points) == maxTDAPoints {
			break
		}
	}
	return points
}

func distance3(a, b [3]float64) float64 {
	sum := 0.0
	for i := range a {
		d := a[i] - b[i]
		sum += d * d
	}
	return math.Sqrt(sum)
}

func robustSpread(values []float64) float64 {
	if len(values) < 2 {
		return 0
	}
	sorted := append([]float64(nil), values...)
	sort.Float64s(sorted)
	q1 := empiricalQuantile(sorted, 0.25)
	q3 := empiricalQuantile(sorted, 0.75)
	return q3 - q1
}

type dsu struct {
	parent []int
	rank   []int
	count  int
}

func newDSU(n int) *dsu {
	d := &dsu{parent: make([]int, n), rank: make([]int, n), count: n}
	for i := range d.parent {
		d.parent[i] = i
	}
	return d
}

func (d *dsu) find(x int) int {
	for d.parent[x] != x {
		d.parent[x] = d.parent[d.parent[x]]
		x = d.parent[x]
	}
	return x
}

func (d *dsu) union(a, b int) {
	ra, rb := d.find(a), d.find(b)
	if ra == rb {
		return
	}
	if d.rank[ra] < d.rank[rb] {
		ra, rb = rb, ra
	}
	d.parent[rb] = ra
	if d.rank[ra] == d.rank[rb] {
		d.rank[ra]++
	}
	d.count--
}

func (d *dsu) components() int { return d.count }

type bitSet []uint64

func newBitSet(bits int) bitSet {
	return make(bitSet, (bits+63)/64)
}

func (b bitSet) set(i int) {
	if i < 0 || i/64 >= len(b) {
		return
	}
	b[i/64] |= uint64(1) << uint(i%64)
}

func (b bitSet) xor(other bitSet) {
	for i := range b {
		if i < len(other) {
			b[i] ^= other[i]
		}
	}
}

func (b bitSet) pivot() int {
	for i := len(b) - 1; i >= 0; i-- {
		if b[i] == 0 {
			continue
		}
		for bit := 63; bit >= 0; bit-- {
			if b[i]&(uint64(1)<<uint(bit)) != 0 {
				return i*64 + bit
			}
		}
	}
	return -1
}
