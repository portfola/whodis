package whodis

// collect runs every gathering step. Each step records its own failures on
// the report and never aborts the run.
func collect(r *Report, c *cache) {
	gatherDNS(r)
	gatherRegistration(r, c)
	gatherHosting(r)
	gatherTLS(r)
	gatherSite(r)
}
