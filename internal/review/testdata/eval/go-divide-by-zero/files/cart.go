package main

func averagePrice(prices []int) int {
	total := 0
	for _, price := range prices {
		total += price
	}
	return Average(total, len(prices))
}
