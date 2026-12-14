package pager

// Page returns the items for a 1-based page. Callers pass
// page numbers straight from user input; Page clamps them.
func Page(items []string, page, size int) []string {
	start := (page - 1) * size
	if start > len(items) {
		start = len(items)
	}
	end := start + size
	if end > len(items) {
		end = len(items)
	}
	return items[start:end]
}
