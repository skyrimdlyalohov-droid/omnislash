package probe

import (
	"fmt"
	"math"
	"math/cmplx"
	"sort"
	"time"
)

// Layer 1 of the extended contour: operator-theoretic timing (Koopman/DMD)
// and max-plus tropical geometry for collision scheduling. Both implementations
// are deterministic and use only the Go standard library.

// KoopmanDMD is a low-rank dynamic mode decomposition of a delay series. The
// discrete operator A satisfies X' ~= A X; its eigenvalues are
// lambda_k = exp((sigma_k + i*omega_k)*dt), so sigma is the decay/growth rate
// and omega the buffer reset frequency in rad/s.
type KoopmanDMD struct {
	Eigenvalues   []complex128
	Modes         [][]complex128 // state dimension x mode count
	Sigma         []float64
	Omega         []float64
	DominantSigma float64
	DominantOmega float64
	DeltaT        time.Duration
	Rank          int
}

// DMDSnapshots builds the shifted state matrices from a scalar latency series.
// State dimension dim means X[j][i] = series[i+j] and X'[j][i] = series[i+j+1].
func DMDSnapshots(series []float64, dim int) (x, xp [][]float64) {
	if dim <= 0 {
		dim = 2
	}
	if len(series) < dim+2 {
		return nil, nil
	}
	count := len(series) - dim
	x = make([][]float64, dim)
	xp = make([][]float64, dim)
	for j := 0; j < dim; j++ {
		x[j] = make([]float64, count)
		xp[j] = make([]float64, count)
		for i := 0; i < count; i++ {
			x[j][i] = series[i+j]
			xp[j][i] = series[i+j+1]
		}
	}
	return x, xp
}

// FitKoopmanDMD computes the leading Koopman modes via SVD of X (Jacobi
// eigensolver on X X^T), a low-rank operator A_r, and Durand-Kerner roots of
// its characteristic polynomial. Small state spaces (2-10) are all that a
// buffer-phase estimator needs, which keeps the pure-Go eigensolver exact
// enough for microsecond scheduling.
func FitKoopmanDMD(x, xp [][]float64, deltaT time.Duration) (KoopmanDMD, error) {
	result := KoopmanDMD{DeltaT: deltaT}
	if len(x) == 0 || len(xp) != len(x) || len(x[0]) == 0 || len(xp[0]) != len(x[0]) {
		return result, fmt.Errorf("dmd: empty or mismatched snapshots")
	}
	m, n := len(x), len(x[0])
	gram := make([][]float64, m)
	for i := range gram {
		gram[i] = make([]float64, m)
		for j := 0; j < m; j++ {
			for k := 0; k < n; k++ {
				gram[i][j] += x[i][k] * x[j][k]
			}
		}
	}
	eigValues, eigVectors := symmetricEigen(gram)
	maxEig := 0.0
	for _, value := range eigValues {
		if value > maxEig {
			maxEig = value
		}
	}
	if maxEig <= 0 {
		return result, fmt.Errorf("dmd: degenerate state matrix")
	}
	// Columns of eigVectors are the left singular vectors U.
	rank := 0
	singular := make([]float64, m)
	for i := 0; i < m; i++ {
		singular[i] = math.Sqrt(math.Max(eigValues[i], 0))
		if singular[i] > 1e-7*math.Sqrt(maxEig) {
			rank++
		}
	}
	if rank == 0 {
		return result, fmt.Errorf("dmd: no nontrivial singular values")
	}
	u := make([][]float64, m)
	for i := 0; i < m; i++ {
		u[i] = make([]float64, rank)
	}
	v := make([][]float64, n)
	for i := 0; i < n; i++ {
		v[i] = make([]float64, rank)
	}
	for k := 0; k < rank; k++ {
		for i := 0; i < m; i++ {
			u[i][k] = eigVectors[i][k]
		}
		for j := 0; j < n; j++ {
			sum := 0.0
			for i := 0; i < m; i++ {
				sum += x[i][j] * u[i][k]
			}
			v[j][k] = sum / singular[k]
		}
	}
	// A_r = U^T X' V Sigma^-1.
	small := make([][]float64, rank)
	for i := 0; i < rank; i++ {
		small[i] = make([]float64, rank)
		for j := 0; j < rank; j++ {
			sum := 0.0
			for a := 0; a < m; a++ {
				for b := 0; b < n; b++ {
					sum += u[a][i] * xp[a][b] * v[b][j]
				}
			}
			small[i][j] = sum / singular[j]
		}
	}
	roots := polynomialRoots(charPolynomial(small))
	dtSeconds := deltaT.Seconds()
	if dtSeconds <= 0 {
		dtSeconds = float64(time.Millisecond) / float64(time.Second)
	}
	result.Rank = rank
	result.Eigenvalues = roots
	result.Modes = make([][]complex128, m)
	for i := 0; i < m; i++ {
		result.Modes[i] = make([]complex128, len(roots))
	}
	for k, root := range roots {
		magnitude := cmplx.Abs(root)
		sigma := 0.0
		if magnitude > 0 {
			sigma = math.Log(magnitude) / dtSeconds
		}
		omega := cmplx.Phase(root) / dtSeconds
		result.Sigma = append(result.Sigma, sigma)
		result.Omega = append(result.Omega, omega)
		eigVec := complexEigenvector(small, root)
		for i := 0; i < m; i++ {
			for j := 0; j < rank && j < len(eigVec); j++ {
				result.Modes[i][k] += complex(u[i][j], 0) * eigVec[j]
			}
		}
	}
	// Prefer an oscillatory mode: a buffer reset has omega != 0. Among
	// oscillators use the largest modulus, then the largest amplitude.
	best := -1
	bestScore := -1.0
	for k := range roots {
		score := cmplx.Abs(roots[k]) + math.Abs(result.Omega[k])*dtSeconds*1e-3
		if math.Abs(result.Omega[k]) > 1e-9 && score > bestScore {
			best, bestScore = k, score
		}
	}
	if best < 0 {
		for k := range roots {
			if cmplx.Abs(roots[k]) > bestScore {
				best, bestScore = k, cmplx.Abs(roots[k])
			}
		}
	}
	if best >= 0 {
		result.DominantSigma = result.Sigma[best]
		result.DominantOmega = result.Omega[best]
	}
	return result, nil
}

// FitBufferPhase fits the operator model from a short latency series. A
// dedicated wrapper keeps probe call sites small and makes the minimum sample
// count explicit: a two-dimensional delay embedding needs four observations.
func FitBufferPhase(latencies []float64, dt time.Duration) (KoopmanDMD, bool) {
	x, xp := DMDSnapshots(latencies, 2)
	fit, err := FitKoopmanDMD(x, xp, dt)
	if err != nil || len(fit.Omega) == 0 || math.IsNaN(fit.DominantOmega) {
		return KoopmanDMD{}, false
	}
	return fit, true
}

// AntiPhaseOffset returns half of the dominant reset period: the moment when a
// backend buffer is furthest from its flush point. It is clamped so a noisy
// near-DC mode cannot delay a chunk indefinitely.
func (d KoopmanDMD) AntiPhaseOffset() time.Duration {
	if math.Abs(d.DominantOmega) < 1e-9 {
		return 0
	}
	half := math.Pi / math.Abs(d.DominantOmega)
	if half <= 0 || math.IsInf(half, 0) {
		return 0
	}
	if half > 0.5 { // never wait longer than 500ms for a phase window
		half = 0.5
	}
	return time.Duration(half * float64(time.Second))
}

// symmetricEigen performs cyclic Jacobi rotations on a real symmetric matrix.
func symmetricEigen(matrix [][]float64) (values []float64, vectors [][]float64) {
	n := len(matrix)
	values = make([]float64, n)
	vectors = make([][]float64, n)
	for i := range vectors {
		vectors[i] = make([]float64, n)
		vectors[i][i] = 1
	}
	for sweep := 0; sweep < 100; sweep++ {
		changed := false
		for p := 0; p < n; p++ {
			for q := p + 1; q < n; q++ {
				off := matrix[p][q]
				if math.Abs(off) < 1e-14*(1+math.Abs(matrix[p][p])+math.Abs(matrix[q][q])) {
					continue
				}
				changed = true
				theta := 0.5 * math.Atan2(2*off, matrix[q][q]-matrix[p][p])
				c, s := math.Cos(theta), math.Sin(theta)
				// Jacobi is a simultaneous similarity transform: every read
				// must come from the pre-rotation matrix.
				previous := make([][]float64, n)
				for k := range previous {
					previous[k] = append([]float64(nil), matrix[k]...)
				}
				for k := 0; k < n; k++ {
					matrix[k][p] = c*previous[k][p] - s*previous[k][q]
					matrix[k][q] = s*previous[k][p] + c*previous[k][q]
				}
				// The row half of J^T A J must read the column-updated matrix;
				// reading the pre-rotation matrix again breaks symmetry.
				afterColumns := make([][]float64, n)
				for k := range afterColumns {
					afterColumns[k] = append([]float64(nil), matrix[k]...)
				}
				for k := 0; k < n; k++ {
					matrix[p][k] = c*afterColumns[p][k] - s*afterColumns[q][k]
					matrix[q][k] = s*afterColumns[p][k] + c*afterColumns[q][k]
				}
				for k := 0; k < n; k++ {
					vkp, vkq := vectors[k][p], vectors[k][q]
					vectors[k][p] = c*vkp - s*vkq
					vectors[k][q] = s*vkp + c*vkq
				}
			}
		}
		if !changed {
			break
		}
	}
	for i := 0; i < n; i++ {
		values[i] = matrix[i][i]
	}
	// Descending order keeps the leading singular vectors in columns 0..rank-1.
	pairs := make([]struct {
		value  float64
		column int
	}, n)
	for i := range pairs {
		pairs[i] = struct {
			value  float64
			column int
		}{values[i], i}
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].value > pairs[j].value })
	sortedValues := make([]float64, n)
	sortedVectors := make([][]float64, n)
	for row := range sortedVectors {
		sortedVectors[row] = make([]float64, n)
	}
	for i, pair := range pairs {
		sortedValues[i] = pair.value
		for row := 0; row < n; row++ {
			sortedVectors[row][i] = vectors[row][pair.column]
		}
	}
	return sortedValues, sortedVectors
}

// charPolynomial returns coefficients c[0..n] of det(lambda I - A) =
// lambda^n + c1 lambda^(n-1) + ... + cn (Faddeev-LeVerrier).
func charPolynomial(a [][]float64) []float64 {
	n := len(a)
	c := make([]float64, n+1)
	c[0] = 1 // det(lambda I - A) is monic
	aux := make([][]float64, n)
	for i := range aux {
		aux[i] = make([]float64, n)
		aux[i][i] = 1
	}
	for k := 1; k <= n; k++ {
		product := make([][]float64, n)
		for i := 0; i < n; i++ {
			product[i] = make([]float64, n)
			for j := 0; j < n; j++ {
				for m := 0; m < n; m++ {
					product[i][j] += a[i][m] * aux[m][j]
				}
			}
		}
		trace := 0.0
		for i := 0; i < n; i++ {
			trace += product[i][i]
		}
		c[k] = -trace / float64(k)
		for i := 0; i < n; i++ {
			aux[i][i] += c[k]
		}
		copy(aux, product)
		for i := 0; i < n; i++ {
			aux[i][i] += c[k]
		}
	}
	return c
}

// polynomialRoots uses Durand-Kerner for the small (<=10) characteristic
// polynomial produced by DMD.
func polynomialRoots(coeff []float64) []complex128 {
	degree := len(coeff) - 1
	if degree <= 0 {
		return nil
	}
	scale := 1.0
	if coeff[0] != 0 {
		scale = math.Abs(coeff[0])
	}
	roots := make([]complex128, degree)
	// Classic Durand-Kerner seeds, spread on a circle with the Cauchy radius.
	radius := 1.0
	for _, c := range coeff[1:] {
		if ratio := math.Abs(c) / scale; ratio > radius {
			radius = ratio
		}
	}
	for i := range roots {
		angle := 2 * math.Pi * float64(i) / float64(degree)
		roots[i] = complex(radius*math.Cos(angle), radius*math.Sin(angle))
	}
	for iter := 0; iter < 1000; iter++ {
		changed := false
		for i := range roots {
			p := evalPoly(coeff, roots[i])
			if cmplx.Abs(p) <= 1e-12*scale {
				continue
			}
			denom := complex(1, 0)
			for j := range roots {
				if i == j {
					continue
				}
				denom *= roots[i] - roots[j]
			}
			if cmplx.Abs(denom) < 1e-15 {
				continue
			}
			step := p / denom
			// A damped step keeps the iteration stable while coincident seeds
			// are still separating.
			if magnitude := cmplx.Abs(step); magnitude > 1 {
				step /= complex(magnitude, 0)
			}
			if cmplx.Abs(step) > 1e-12*scale {
				changed = true
			}
			roots[i] -= step
		}
		if !changed {
			break
		}
	}
	sort.Slice(roots, func(i, j int) bool { return cmplx.Abs(roots[i]) > cmplx.Abs(roots[j]) })
	return roots
}

func evalPoly(coeff []float64, z complex128) complex128 {
	result := complex(0, 0)
	for _, c := range coeff {
		result = result*z + complex(c, 0)
	}
	return result
}

// complexEigenvector solves (A - lambda I) v ~= 0 by shifted inverse iteration.
func complexEigenvector(a [][]float64, lambda complex128) []complex128 {
	n := len(a)
	v := make([]complex128, n)
	for i := range v {
		v[i] = complex(1.0/float64(i+1), 0)
	}
	shift := complex(1e-8, 0)
	for iter := 0; iter < 40; iter++ {
		b := append([]complex128(nil), v...)
		solved := solveComplex(a, lambda, shift, b)
		if solved == nil {
			break
		}
		norm := 0.0
		for _, value := range solved {
			norm += cmplx.Abs(value)
		}
		if norm <= 0 {
			break
		}
		for i := range solved {
			solved[i] /= complex(norm, 0)
		}
		delta := 0.0
		for i := range solved {
			delta += cmplx.Abs(solved[i] - v[i])
		}
		v = solved
		if delta < 1e-10 {
			break
		}
	}
	return v
}

func solveComplex(a [][]float64, lambda, shift complex128, rhs []complex128) []complex128 {
	n := len(rhs)
	aug := make([][]complex128, n)
	for i := 0; i < n; i++ {
		aug[i] = make([]complex128, n+1)
		for j := 0; j < n; j++ {
			aug[i][j] = complex(a[i][j], 0)
		}
		aug[i][i] -= lambda
		aug[i][i] += shift
		aug[i][n] = rhs[i]
	}
	for col := 0; col < n; col++ {
		pivot := col
		for r := col + 1; r < n; r++ {
			if cmplx.Abs(aug[r][col]) > cmplx.Abs(aug[pivot][col]) {
				pivot = r
			}
		}
		if cmplx.Abs(aug[pivot][col]) < 1e-14 {
			return nil
		}
		if pivot != col {
			aug[pivot], aug[col] = aug[col], aug[pivot]
		}
		div := aug[col][col]
		for j := col; j <= n; j++ {
			aug[col][j] /= div
		}
		for r := 0; r < n; r++ {
			if r == col {
				continue
			}
			factor := aug[r][col]
			if factor == 0 {
				continue
			}
			for j := col; j <= n; j++ {
				aug[r][j] -= factor * aug[col][j]
			}
		}
	}
	out := make([]complex128, n)
	for i := range out {
		out[i] = aug[i][n]
	}
	return out
}

// TropicalSample is one (launch, upstream arrival) probe of a proxy path.
type TropicalSample struct {
	Launch  time.Duration
	Arrival time.Duration
}

// TropicalVertex is a breakpoint of the fitted max-plus delay polynomial.
type TropicalVertex struct {
	Launch  time.Duration
	Arrival time.Duration
	Slope   float64
}

// TropicalRaceOffsets is the collision schedule for parallel micro-requests.
type TropicalRaceOffsets struct {
	Vertices  [][]TropicalVertex
	Offsets   []time.Duration
	Collision time.Duration
}

// ComputeTropicalRaceOffsets fits an upper envelope (max of affine segments)
// per proxy in the max-plus semiring a⊕b=max, a⊗b=a+b, then invert each
// envelope at a common upstream arrival time. The returned offsets are
// microsecond-precise launch delays relative to the earliest path.
func ComputeTropicalRaceOffsets(series [][]TropicalSample, target time.Duration) TropicalRaceOffsets {
	out := TropicalRaceOffsets{Vertices: make([][]TropicalVertex, len(series)), Offsets: make([]time.Duration, len(series))}
	fitted := make([][]TropicalVertex, len(series))
	for i, samples := range series {
		fitted[i] = tropicalUpperHull(samples)
		out.Vertices[i] = fitted[i]
	}
	if len(fitted) == 0 {
		return out
	}
	common := target
	if common <= 0 {
		// Default collision point: the median of the observed arrival range.
		var arrivals []time.Duration
		for _, samples := range series {
			for _, s := range samples {
				arrivals = append(arrivals, s.Arrival)
			}
		}
		if len(arrivals) == 0 {
			return out
		}
		sort.Slice(arrivals, func(a, b int) bool { return arrivals[a] < arrivals[b] })
		common = arrivals[len(arrivals)/2]
	}
	out.Collision = common
	launches := make([]time.Duration, len(fitted))
	for i, vertices := range fitted {
		launch := invertTropicalEnvelope(vertices, common)
		launches[i] = launch
	}
	earliest := launches[0]
	for _, launch := range launches {
		if launch < earliest {
			earliest = launch
		}
	}
	for i, launch := range launches {
		offset := launch - earliest
		if offset < 0 {
			offset = 0
		}
		if offset > 10*time.Millisecond {
			offset = 10 * time.Millisecond // antispam ceiling
		}
		out.Offsets[i] = offset
	}
	return out
}

// tropicalUpperHull keeps only samples that are never dominated by the max of
// previous affine segments. Consecutive kept samples form the vertices.
func tropicalUpperHull(samples []TropicalSample) []TropicalVertex {
	if len(samples) == 0 {
		return nil
	}
	points := append([]TropicalSample(nil), samples...)
	sort.Slice(points, func(i, j int) bool { return points[i].Launch < points[j].Launch })
	vertices := make([]TropicalVertex, 0, len(points))
	for _, point := range points {
		launchUS := float64(point.Launch.Microseconds())
		arrivalUS := float64(point.Arrival.Microseconds())
		for len(vertices) > 0 {
			last := vertices[len(vertices)-1]
			if last.Launch == point.Launch {
				if point.Arrival > last.Arrival {
					vertices[len(vertices)-1] = TropicalVertex{
						Launch: point.Launch, Arrival: point.Arrival, Slope: last.Slope,
					}
				}
				break
			}
			slope := (arrivalUS - float64(last.Arrival.Microseconds())) /
				(launchUS - float64(last.Launch.Microseconds()))
			if slope > last.Slope && len(vertices) > 1 {
				vertices = vertices[:len(vertices)-1]
				continue
			}
			vertices = append(vertices, TropicalVertex{Launch: point.Launch, Arrival: point.Arrival, Slope: slope})
			break
		}
		if len(vertices) == 0 {
			// A lone probe cannot determine a queue slope; assume one unit of
			// upstream delay per unit of launch delay so inversion can still
			// extrapolate to a later collision point.
			slope := 0.0
			if len(points) == 1 {
				slope = 1
			}
			vertices = append(vertices, TropicalVertex{Launch: point.Launch, Arrival: point.Arrival, Slope: slope})
		}
	}
	return vertices
}

func invertTropicalEnvelope(vertices []TropicalVertex, target time.Duration) time.Duration {
	if len(vertices) == 0 {
		return 0
	}
	targetUS := float64(target.Microseconds())
	if targetUS <= float64(vertices[0].Arrival.Microseconds()) {
		return vertices[0].Launch
	}
	for i := 0; i+1 < len(vertices); i++ {
		a, b := vertices[i], vertices[i+1]
		lo, hi := float64(a.Arrival.Microseconds()), float64(b.Arrival.Microseconds())
		if targetUS <= hi {
			if hi <= lo {
				return b.Launch
			}
			fraction := (targetUS - lo) / (hi - lo)
			launch := float64(a.Launch.Microseconds()) + fraction*float64(b.Launch.Microseconds()-a.Launch.Microseconds())
			return time.Duration(launch) * time.Microsecond
		}
	}
	last := vertices[len(vertices)-1]
	if last.Slope > 0 {
		extra := (targetUS - float64(last.Arrival.Microseconds())) / last.Slope
		return last.Launch + time.Duration(extra)*time.Microsecond
	}
	return last.Launch
}
