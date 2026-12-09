package athena

import (
	"fmt"
	"github.com/nrndev/pogi/internal/core"
	"strings"
)

// notFound is a catalog, schema or table a query names that does not exist, worded as Trino words it.
// Athena plans a query before it runs, so these fail the query without reading any data.
func (j *job) checkRefs(sql, catalog string) error {
	toks, err := lex(sql, false)
	if err != nil {
		return nil // the engine words syntax errors
	}
	cte := map[string]bool{} // WITH name AS (...)
	for i := 0; i+2 < len(toks); i++ {
		if toks[i].ident() && toks[i+1].is("AS") && toks[i+2].is("(") {
			cte[strings.ToLower(toks[i].s)] = true
		}
	}
	dbs := map[string]map[string]gTable{} // nil: no such database
	for i, t := range toks {
		if !t.is("FROM") && !t.is("JOIN") || insideFunc(toks, i) || i > 0 && toks[i-1].is("DISTINCT") {
			continue
		}
		k := i + 1
		var chain []tok
		for k < len(toks) && toks[k].ident() {
			chain = append(chain, toks[k])
			if k+2 < len(toks) && toks[k+1].is(".") && toks[k+2].ident() {
				k += 2
				continue
			}
			break
		}
		if len(chain) == 0 || k+1 < len(toks) && toks[k+1].is("(") || len(chain) == 1 && cte[strings.ToLower(chain[0].s)] {
			continue
		}
		at := where(sql, chain[0].pos)
		cat, db, name := catalog, j.db, strings.ToLower(chain[len(chain)-1].s)
		if n := len(chain); n >= 2 {
			db = strings.ToLower(chain[n-2].s)
		}
		if len(chain) == 3 {
			cat = chain[0].s
		}
		if cat != "" && !strings.EqualFold(cat, "awsdatacatalog") { // other catalogs are not read from Glue
			if !j.catalogExists(cat) {
				m := fmt.Sprintf("CATALOG_NOT_FOUND: line %s: Catalog '%s' does not exist", at, strings.ToLower(cat))
				return &userErr{m, m, 1006}
			}
			continue
		}
		if db == "information_schema" {
			continue
		}
		tables, seen := dbs[db]
		if !seen {
			var err error
			if tables, err = j.tables(db, ""); err != nil {
				tables = nil
			}
			dbs[db] = tables
		}
		if tables == nil {
			m := fmt.Sprintf("SCHEMA_NOT_FOUND: line %s: Schema '%s' does not exist", at, db)
			return &userErr{m, m, 1301}
		}
		if _, ok := tables[name]; !ok {
			m := fmt.Sprintf("TABLE_NOT_FOUND: line %s: Table 'awsdatacatalog.%s.%s' does not exist", at, db, name)
			return &userErr{m, m, 1301}
		}
	}
	return nil
}

// insideFunc reports whether the token is inside extract(... FROM x), trim(... FROM x) and the like.
func insideFunc(toks []tok, i int) bool {
	depth := 0
	for k := i - 1; k >= 0; k-- {
		switch {
		case toks[k].is(")"):
			depth++
		case toks[k].is("("):
			if depth > 0 {
				depth--
				continue
			}
			if k > 0 {
				switch strings.ToUpper(toks[k-1].s) {
				case "EXTRACT", "TRIM", "SUBSTRING", "POSITION", "OVERLAY":
					return true
				}
			}
			return false
		}
	}
	return false
}

func (j *job) catalogExists(name string) bool {
	j.s.mu.Lock()
	defer j.s.mu.Unlock()
	_, err := j.s.catalog(&core.Ctx{Account: j.account, Region: j.region}, name)
	return err == nil
}
