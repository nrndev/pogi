package opensearch

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"strconv"
	"time"

	"github.com/nrndev/pogi/internal/core"
)

// An offering is one line of the reserved instance catalog.
type offering struct {
	ID, Instance, Payment string
	Duration              int
	Fixed, Hourly         float64
}

// offerings is pogi's own small catalog: AWS's real one has no meaning on a laptop. Prices are
// round placeholders, with the same shape AWS uses (an upfront part and an hourly part).
// ponytail: 5 instance types; add rows to widen it.
var offerings = func() []offering {
	var out []offering
	for i, t := range []string{"m6g.large.search", "m6g.xlarge.search", "r6g.large.search", "r6g.xlarge.search", "c6g.large.search"} {
		hourly := 0.1 * float64(i+1)
		for _, years := range []int{1, 3} {
			hours := float64(years * 8760)
			for _, p := range []string{"NO_UPFRONT", "PARTIAL_UPFRONT", "ALL_UPFRONT"} {
				o := offering{Instance: t, Payment: p, Duration: years * 31536000}
				switch p {
				case "NO_UPFRONT":
					o.Hourly = hourly * 0.7
				case "PARTIAL_UPFRONT":
					o.Fixed, o.Hourly = hourly*0.35*hours, hourly*0.35
				default:
					o.Fixed = hourly * 0.65 * hours
				}
				sum := sha256.Sum256([]byte(t + p + strconv.Itoa(years)))
				h := hex.EncodeToString(sum[:16])
				o.ID = h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
				out = append(out, o)
			}
		}
	}
	return out
}()

func (o offering) view() map[string]any {
	return map[string]any{"ReservedInstanceOfferingId": o.ID, "InstanceType": o.Instance, "Duration": o.Duration, "FixedPrice": o.Fixed,
		"UsagePrice": 0.0, "CurrencyCode": "USD", "PaymentOption": o.Payment,
		"RecurringCharges": []any{map[string]any{"RecurringChargeAmount": o.Hourly, "RecurringChargeFrequency": "Hourly"}}}
}

func findOffering(id string) *offering {
	for i := range offerings {
		if offerings[i].ID == id {
			return &offerings[i]
		}
	}
	return nil
}

// Reservation is a purchased offering.
type Reservation struct {
	ID, Name, Offering string
	Count              int
	Start              time.Time
}

// page cuts list at the request's maxResults and nextToken (an offset, hidden in base64) and says where the next page starts.
func page[T any](r *http.Request, list []T, def int) ([]T, any, error) {
	max, off := def, 0
	if v := r.URL.Query().Get("maxResults"); v != "" {
		max, _ = strconv.Atoi(v)
	}
	if t := r.URL.Query().Get("nextToken"); t != "" {
		b, err := base64.RawURLEncoding.DecodeString(t)
		n, err2 := strconv.Atoi(string(b))
		if err != nil || err2 != nil || n < 0 {
			return nil, nil, invalid("Pagination token provided is invalid")
		}
		n = min(n, len(list)) // past the end: the list shrank since pogi issued the token
		off = n
	}
	end := min(off+max, len(list))
	var next any
	if end < len(list) {
		next = base64.RawURLEncoding.EncodeToString([]byte(strconv.Itoa(end)))
	}
	return list[off:end], next, nil
}

func (s *Service) describeOfferings(c *core.Ctx, r *http.Request, _ bool) (any, error) {
	list := []map[string]any{}
	if id := r.URL.Query().Get("offeringId"); id != "" {
		o := findOffering(id)
		if o == nil {
			return nil, core.Errorf(404, "ResourceNotFoundException", "Offering id not found")
		}
		list = append(list, o.view())
		return map[string]any{"ReservedInstanceOfferings": list}, nil
	}
	for _, o := range offerings {
		list = append(list, o.view())
	}
	part, next, err := page(r, list, 100)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ReservedInstanceOfferings": part, "NextToken": next}, nil
}

func (s *Service) purchase(c *core.Ctx, r *http.Request, _ bool) (any, error) {
	var in struct {
		ReservedInstanceOfferingId, ReservationName string
		InstanceCount                               int
	}
	if err := decode(r, &in); err != nil {
		return nil, err
	}
	if findOffering(in.ReservedInstanceOfferingId) == nil {
		return nil, core.Errorf(404, "ResourceNotFoundException", "Offering id not found")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	id := core.UUID()
	s.st.Reserved[c.Account+"/"+c.Region+"/"+id] = &Reservation{ID: id, Name: in.ReservationName, Offering: in.ReservedInstanceOfferingId,
		Count: max(in.InstanceCount, 1), Start: time.Now().UTC()}
	return map[string]any{"ReservedInstanceId": id, "ReservationName": in.ReservationName}, nil
}

func (s *Service) describeReserved(c *core.Ctx, r *http.Request, _ bool) (any, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	want := r.URL.Query().Get("reservationId")
	list := []map[string]any{}
	for _, k := range core.SortedKeys(s.st.Reserved) {
		rv := s.st.Reserved[k]
		if k[:len(c.Account+"/"+c.Region+"/")] != c.Account+"/"+c.Region+"/" || want != "" && rv.ID != want {
			continue
		}
		o := findOffering(rv.Offering)
		v := o.view()
		v["ReservedInstanceId"], v["ReservationName"], v["InstanceCount"], v["StartTime"], v["State"] = rv.ID, rv.Name, rv.Count, core.Time(rv.Start), "active"
		delete(v, "ReservedInstanceOfferingId")
		v["ReservedInstanceOfferingId"] = rv.Offering
		list = append(list, v)
	}
	part, next, err := page(r, list, 100)
	if err != nil {
		return nil, err
	}
	return map[string]any{"ReservedInstances": part, "NextToken": next}, nil
}
