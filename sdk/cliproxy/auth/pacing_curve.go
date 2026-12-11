package auth

import (
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"sort"
	"strconv"
	"strings"
)

// PacingCurveMetadataKey is the auth-file key that overrides the global pacing
// curve for one credential, e.g. "pacing_curve": [[0,0],[2,0.5],[7,1]].
const PacingCurveMetadataKey = "pacing_curve"

// pacingWeekDays is the length of the paced window in days.
const pacingWeekDays = 7.0

// PacingPoint is one point of a pacing curve: by Day days after the weekly
// window started, Frac of the credential's weekly allowance may be used.
type PacingPoint struct {
	Day  float64 `json:"day"`
	Frac float64 `json:"frac"`
}

// PacingCurve is a piecewise-linear plan through the weekly window. Frac is a
// fraction of the credential's weekly cap (or of the whole quota without one).
type PacingCurve []PacingPoint

// DefaultPacingCurve spends 60% of the week's allowance in the first three days
// and spreads the remaining 40% evenly over the last four.
func DefaultPacingCurve() PacingCurve {
	return PacingCurve{{0, 0}, {3, 0.60}, {7, 1.0}}
}

// At returns the planned fraction at day (clamped to the window).
func (c PacingCurve) At(day float64) float64 {
	if len(c) == 0 {
		c = DefaultPacingCurve()
	}
	if math.IsNaN(day) || day <= c[0].Day {
		return c[0].Frac
	}
	last := c[len(c)-1]
	if day >= last.Day {
		return last.Frac
	}
	for i := 1; i < len(c); i++ {
		a, b := c[i-1], c[i]
		if day <= b.Day {
			if b.Day == a.Day {
				return b.Frac
			}
			return a.Frac + (b.Frac-a.Frac)*(day-a.Day)/(b.Day-a.Day)
		}
	}
	return last.Frac
}

// Pairs returns the curve as [[day, frac], ...] for JSON/YAML output.
func (c PacingCurve) Pairs() [][]float64 {
	out := make([][]float64, 0, len(c))
	for _, p := range c {
		out = append(out, []float64{round4(p.Day), round4(p.Frac)})
	}
	return out
}

// String renders the curve compactly, e.g. "0d:0% 3d:60% 7d:100%".
func (c PacingCurve) String() string {
	parts := make([]string, 0, len(c))
	for _, p := range c {
		parts = append(parts, strconv.FormatFloat(round4(p.Day), 'f', -1, 64)+"d:"+strconv.FormatFloat(round4(p.Frac*100), 'f', -1, 64)+"%")
	}
	return strings.Join(parts, " ")
}

func round4(v float64) float64 { return math.Round(v*10000) / 10000 }

// ParsePacingCurve accepts [[day, frac], ...] in any of the shapes JSON or YAML
// decoding produce ([]any, [][]float64, json.Number, strings, "60%"), or a JSON
// string of that list. Fractions above 1.1 are read as percentages (60 -> 0.6).
// The curve gets (0,0) and (7,1) endpoints when they are missing.
func ParsePacingCurve(raw any) (PacingCurve, error) {
	if raw == nil {
		return nil, errors.New("pacing curve is empty")
	}
	if s, ok := raw.(string); ok {
		var decoded any
		if err := json.Unmarshal([]byte(strings.TrimSpace(s)), &decoded); err != nil {
			return nil, fmt.Errorf("pacing curve: %w", err)
		}
		raw = decoded
	}
	var rows [][]any
	switch v := raw.(type) {
	case [][]float64:
		for _, r := range v {
			row := make([]any, len(r))
			for i := range r {
				row[i] = r[i]
			}
			rows = append(rows, row)
		}
	case []any:
		for _, item := range v {
			switch r := item.(type) {
			case []any:
				rows = append(rows, r)
			case []float64:
				row := make([]any, len(r))
				for i := range r {
					row[i] = r[i]
				}
				rows = append(rows, row)
			case map[string]any:
				rows = append(rows, []any{r["day"], r["frac"]})
			default:
				return nil, fmt.Errorf("pacing curve point %v is not [day, fraction]", item)
			}
		}
	case PacingCurve:
		return normalizePacingCurve(append(PacingCurve(nil), v...))
	default:
		return nil, fmt.Errorf("pacing curve must be a list of [day, fraction] points, got %T", raw)
	}
	curve := make(PacingCurve, 0, len(rows)+2)
	for _, row := range rows {
		if len(row) != 2 {
			return nil, fmt.Errorf("pacing curve point %v is not [day, fraction]", row)
		}
		day, okDay := pacingNumber(row[0])
		frac, okFrac := pacingNumber(row[1])
		if !okDay || !okFrac {
			return nil, fmt.Errorf("pacing curve point %v is not numeric", row)
		}
		if frac > 1.1 {
			frac /= 100
		}
		curve = append(curve, PacingPoint{Day: day, Frac: frac})
	}
	return normalizePacingCurve(curve)
}

func normalizePacingCurve(curve PacingCurve) (PacingCurve, error) {
	if len(curve) == 0 {
		return nil, errors.New("pacing curve is empty")
	}
	sort.SliceStable(curve, func(i, j int) bool { return curve[i].Day < curve[j].Day })
	for i, p := range curve {
		if math.IsNaN(p.Day) || math.IsNaN(p.Frac) || math.IsInf(p.Day, 0) || math.IsInf(p.Frac, 0) {
			return nil, errors.New("pacing curve has a non-finite value")
		}
		if p.Day < 0 || p.Day > pacingWeekDays {
			return nil, fmt.Errorf("pacing curve day %v is outside 0..7", p.Day)
		}
		if p.Frac < 0 || p.Frac > 1.1 {
			return nil, fmt.Errorf("pacing curve fraction %v is outside 0..1.1", p.Frac)
		}
		if i > 0 {
			if p.Day == curve[i-1].Day {
				return nil, fmt.Errorf("pacing curve has two points on day %v", p.Day)
			}
			if p.Frac < curve[i-1].Frac {
				return nil, errors.New("pacing curve must not decrease")
			}
		}
	}
	if curve[0].Day > 0 {
		curve = append(PacingCurve{{0, 0}}, curve...)
	}
	if last := curve[len(curve)-1]; last.Day < pacingWeekDays {
		end := math.Max(1, last.Frac)
		curve = append(curve, PacingPoint{Day: pacingWeekDays, Frac: end})
	}
	return curve, nil
}

func pacingNumber(raw any) (float64, bool) {
	switch v := raw.(type) {
	case float64:
		return v, true
	case float32:
		return float64(v), true
	case int:
		return float64(v), true
	case int64:
		return float64(v), true
	case uint64:
		return float64(v), true
	case json.Number:
		f, err := v.Float64()
		return f, err == nil
	case string:
		s := strings.TrimSpace(v)
		pct := strings.HasSuffix(s, "%")
		f, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(s, "%")), 64)
		if err != nil {
			return 0, false
		}
		if pct {
			f /= 100
		}
		return f, true
	default:
		return 0, false
	}
}

// authPacingCurve returns the credential's own curve override, if valid.
func authPacingCurve(auth *Auth) (PacingCurve, bool) {
	if auth == nil || len(auth.Metadata) == 0 {
		return nil, false
	}
	raw, ok := auth.Metadata[PacingCurveMetadataKey]
	if !ok || raw == nil {
		return nil, false
	}
	curve, err := ParsePacingCurve(raw)
	if err != nil {
		return nil, false
	}
	return curve, true
}
