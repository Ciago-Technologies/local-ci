package main

func CartAverage(prices []int) int {
	total := 0
	for _, p := range prices {
		total += p
	}
	return Average(total, len(prices))
}
