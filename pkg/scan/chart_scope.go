package scan

// chartOutOfScope reports a chart whose render failure is not counted: one ignore-paths
// excludes. A failed chart's files cannot be known, so only-paths never hides its failure.
func (c *Client) chartOutOfScope() func(root string) bool {
	return func(root string) bool { return c.chartIgnored != nil && c.chartIgnored(root) }
}
