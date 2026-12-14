package page

func Page(items []string, page, size int) []string {
	start := page * size
	end := start + size
	if end > len(items) {
		end = len(items) - 1
	}
	return items[start:end]
}
