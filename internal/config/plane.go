package config

// Ordered VPN names are matched per destination prefix. Static declarations
// protect destinations even before a VPN first advertises the route.
type Routing struct {
	Enabled      bool                `json:"enabled"`
	Protected    []string            `json:"protectedCIDRs"`
	Exclude      []string            `json:"excludeCIDRs"`
	Priorities   map[string][]string `json:"priorities"`
	Probes       map[string]string   `json:"probes"`
	LocalDomains []string            `json:"localDomains"`
	LocalDNS     []string            `json:"localDNS"`
}
