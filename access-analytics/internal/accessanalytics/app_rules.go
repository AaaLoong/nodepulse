package accessanalytics

import (
	_ "embed"
	"encoding/json"
	"net/netip"
	"regexp"
	"sort"
	"strings"
)

//go:embed application_rules.json
var applicationRulesJSON []byte

type ApplicationRule struct {
	Kind    string `json:"kind"`
	Pattern string `json:"pattern"`
	Source  string `json:"source"`
}
type applicationRuleSet struct {
	ID    string            `json:"id"`
	Name  string            `json:"name"`
	Rules []ApplicationRule `json:"rules"`
}
type applicationRuleFile struct {
	SourceCommit string               `json:"source_commit"`
	Applications []applicationRuleSet `json:"applications"`
}
type applicationRuleRef struct {
	app   int
	rule  ApplicationRule
	score int
}
type applicationRegexRule struct {
	applicationRuleRef
	regex *regexp.Regexp
}
type applicationIPRule struct {
	applicationRuleRef
	prefix netip.Prefix
}
type applicationMatcher struct {
	apps   []applicationRuleSet
	byID   map[string]int
	domain map[string][]applicationRuleRef
	full   map[string][]applicationRuleRef
	regex  []applicationRegexRule
	ip     []applicationIPRule
}

var appMatcher = mustApplicationMatcher()

func mustApplicationMatcher() *applicationMatcher {
	var source applicationRuleFile
	if err := json.Unmarshal(applicationRulesJSON, &source); err != nil {
		panic(err)
	}
	m := &applicationMatcher{apps: source.Applications, byID: map[string]int{}, domain: map[string][]applicationRuleRef{}, full: map[string][]applicationRuleRef{}}
	for index, app := range m.apps {
		if app.ID == "" || app.Name == "" {
			panic("empty application identity")
		}
		if _, ok := m.byID[app.ID]; ok {
			panic("duplicate application identity")
		}
		m.byID[app.ID] = index
		for _, rule := range app.Rules {
			ref := applicationRuleRef{app: index, rule: rule}
			switch rule.Kind {
			case "full":
				ref.score = 100000 + len(rule.Pattern)
				m.full[rule.Pattern] = append(m.full[rule.Pattern], ref)
			case "domain":
				ref.score = 100 * len(rule.Pattern)
				m.domain[rule.Pattern] = append(m.domain[rule.Pattern], ref)
			case "regexp":
				ref.score = 10000 + len(rule.Pattern)
				m.regex = append(m.regex, applicationRegexRule{ref, regexp.MustCompile(rule.Pattern)})
			case "cidr":
				prefix, err := netip.ParsePrefix(rule.Pattern)
				if err != nil {
					panic(err)
				}
				ref.score = prefix.Bits()
				m.ip = append(m.ip, applicationIPRule{ref, prefix})
			default:
				panic("unknown application rule type")
			}
		}
	}
	return m
}

func (m *applicationMatcher) known(id string) bool {
	if id == "other" {
		return true
	}
	_, ok := m.byID[id]
	return ok
}
func (m *applicationMatcher) name(id string) string {
	if id == "other" {
		return "其他"
	}
	if i, ok := m.byID[id]; ok {
		return m.apps[i].Name
	}
	return ""
}

// match returns the most specific application's identity and every rule for
// that application that actually matched. It never resolves domains externally.
func (m *applicationMatcher) match(raw string) (string, []ApplicationRule) {
	target := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(raw)), ".")
	ipText := strings.TrimSuffix(strings.TrimPrefix(target, "["), "]")
	hits := make([]applicationRuleRef, 0, 3)
	if ip, err := netip.ParseAddr(ipText); err == nil {
		ip = ip.Unmap()
		for _, rule := range m.ip {
			if rule.prefix.Contains(ip) {
				hits = append(hits, rule.applicationRuleRef)
			}
		}
	} else {
		hits = append(hits, m.full[target]...)
		for domain := target; domain != ""; {
			hits = append(hits, m.domain[domain]...)
			index := strings.IndexByte(domain, '.')
			if index < 0 {
				break
			}
			domain = domain[index+1:]
		}
		for _, rule := range m.regex {
			if rule.regex.MatchString(target) {
				hits = append(hits, rule.applicationRuleRef)
			}
		}
	}
	if len(hits) == 0 {
		return "other", []ApplicationRule{}
	}
	sort.SliceStable(hits, func(i, j int) bool {
		if hits[i].score != hits[j].score {
			return hits[i].score > hits[j].score
		}
		return hits[i].app < hits[j].app
	})
	winner := hits[0].app
	matched := make([]ApplicationRule, 0, len(hits))
	seen := map[string]bool{}
	for _, hit := range hits {
		if hit.app == winner {
			key := hit.rule.Kind + "\x00" + hit.rule.Pattern
			if !seen[key] {
				matched = append(matched, hit.rule)
				seen[key] = true
			}
		}
	}
	return m.apps[winner].ID, matched
}
